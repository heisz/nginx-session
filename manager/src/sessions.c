/**
 * What it's all about, managing session instances!
 * 
 * Copyright (C) 2018-2027 J.M. Heisz.  All Rights Reserved.
 * See the LICENSE file accompanying the distribution your rights to use
 * this software.
 */
#include "stdconfig.h"
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <openssl/rand.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include "manager.h"
#include "hash.h"
#include "thread.h"
#include "log.h"
#include "mem.h"

/* Lock to prevent write during session logging reconfigure */
static WXThread_Mutex sessionLogLock = WXTHREAD_MUTEX_STATIC_INIT;

/* Shared method for logging messages to the session log */
#define SESSION_LOG_LIMIT 4096
void NGXMGR_SessionLog(const char *format, ...) {
    char message[SESSION_LOG_LIMIT];
    int idx, idy, len, seq, valid;
    uint8_t ch, nxt;
    va_list ap;

    /* Quick check to avoid lock/format if logging inactive */
    if (GlobalData.sessionLogFile == NULL) return;

    /* Format outside of the lock (minimize critical processing) */
    WXLog_GetFormattedTimestamp(message);
    len = strlen(message);
    message[len++] = ' ';
    va_start(ap, format);
    len += vsnprintf(message + len, SESSION_LOG_LIMIT - len, format, ap);
    va_end(ap);
    if (len > SESSION_LOG_LIMIT - 3) len = SESSION_LOG_LIMIT - 3;

    /* Discard control characters (C0 and C1) from request data */
    for (idx = 0; idx < len; idx++) {
        ch = (uint8_t) message[idx];
        if ((ch < 0x20) || (ch == 0x7F)) {
            message[idx] = '?';
            continue;
        }
        if (ch < 0x80) continue;

        /* Only well-formed UTF-8 passes, raw 8-bit (C1) bytes do not */
        if ((ch >= 0xC2) && (ch <= 0xDF)) {
            seq = 2;
        } else if ((ch >= 0xE0) && (ch <= 0xEF)) {
            seq = 3;
        } else if ((ch >= 0xF0) && (ch <= 0xF4)) {
            seq = 4;
        } else {
            seq = 0;
        }
        valid = ((seq != 0) && (idx + seq <= len));
        for (idy = 1; (valid) && (idy < seq); idy++) {
            nxt = (uint8_t) message[idx + idy];
            if ((nxt & 0xC0) != 0x80) valid = FALSE;
        }

        /* Encoded C1 (U+0080-U+009F), overlong, surrogate or out of range */
        if (valid) {
            nxt = (uint8_t) message[idx + 1];
            if (((ch == 0xC2) && (nxt < 0xA0)) ||
                    ((ch == 0xE0) && (nxt < 0xA0)) ||
                    ((ch == 0xED) && (nxt > 0x9F)) ||
                    ((ch == 0xF0) && (nxt < 0x90)) ||
                    ((ch == 0xF4) && (nxt > 0x8F))) valid = FALSE;
        }

        /* Replace just the lead, any trailing bytes are rechecked as such */
        if (!valid) {
            message[idx] = '?';
        } else {
            idx += seq - 1;
        }
    }
    (void) strcpy(message + len, "\n");

    /* Write under lock with recheck in case of reconfigure */
    (void) WXThread_MutexLock(&sessionLogLock);
    if (GlobalData.sessionLogFile != NULL) {
        (void) fprintf(GlobalData.sessionLogFile, "%s", message);
        (void) fflush(GlobalData.sessionLogFile);
    }
    (void) WXThread_MutexUnlock(&sessionLogLock);
}

/* (Re)open the session log according to configuration */
void NGXMGR_ReopenSessionLog() {
    FILE *fp = NULL, *prior;
    int fd;

    /* Open first, swap in lock to avoid logging loss on error */
    if (GlobalData.sessionLogFileName != NULL) {
        /* Create owner-only, the log details session/user activity */
        fd = open(GlobalData.sessionLogFileName,
                  O_WRONLY | O_APPEND | O_CREAT, 0600);
        if (fd >= 0) {
            fp = fdopen(fd, "a");
            if (fp == NULL) (void) close(fd);
        }
        if (fp == NULL) {
            /* Any prior log is still usable */
            WXLog_Error("Unable to open logging file: %s", strerror(errno));
            return;
        }
    }

    (void) WXThread_MutexLock(&sessionLogLock);
    prior = GlobalData.sessionLogFile;
    GlobalData.sessionLogFile = fp;
    (void) WXThread_MutexUnlock(&sessionLogLock);
    if (prior != NULL) (void) fclose(prior);
}

/* Incremental time for writing/persisting last access time to database */
#define SESSION_PERSIST_INTERVAL 60

/* Tracking structure for active session instances */
typedef struct NGXMGRSession {
    int userId;
    char *sessionId, *sourceIpAddr;
    time_t established, lastAccess, lastPersist, expiry;
    WXBuffer attributes;

    /* Chaining of expired sessions during a sweep (under lock) */
    struct NGXMGRSession *expiryNext;
} NGXMGRSession;

/* Common cleanup method for releasing session record, must be calloc */
static void _destroySession(NGXMGRSession *session) {
    if (session->attributes.buffer != NULL)
                        WXBuffer_Destroy(&(session->attributes));
    if (session->sourceIpAddr != NULL) WXFree(session->sourceIpAddr);
    if (session->sessionId != NULL) WXFree(session->sessionId);
    if (session != NULL) WXFree(session);
}

/* The master active sessions table and the mutex accessor for it */
static WXHashTable sessions;
static WXThread_Mutex sessionsLock = WXTHREAD_MUTEX_STATIC_INIT;
static int sessionsInitialized = FALSE;

/* Initialization method for the sessions, might be re-entrant for errors */
void NGXMGR_InitializeSessions() {
    NGXMGRSession *session;
    WXDBConnection *dbconn;
    char cmdbuff[1024];
    WXDBResultSet *rs;
    int idx, cnt = 0;
    const char *val;

    if (sessionsInitialized) return;

    /* At the lowest level, it's just a hashtable! */
    if (!WXHash_InitTable(&sessions, 1024)) {
        WXLog_Error("Failed to initialize sessions management hashtable");
        exit(1);
    }

    /* Quick completion if memory-only session management */
    if (GlobalData.dbConnPool == NULL) {
        sessionsInitialized = TRUE;
        return;
    }

    /* On restart, prune the session database and reload (empty on failure) */
    dbconn = NGXMGR_ObtainDBConnection();
    if (dbconn == NULL) {
        WXLog_Error("Failed to obtain connection to reinit session list");
        sessionsInitialized = TRUE;
        return;
    }

    /* Idle is from last access, falling back to established */
    if (GlobalData.sessionIdleTime > 0) {
        (void) sprintf(cmdbuff,
                       "DELETE FROM ngxsessionmgr.sessions "
                       "WHERE (expires < NOW()) OR "
                             "(COALESCE(last_access, established) + "
                                 "%zu * INTERVAL '1 second' < NOW())",
                       GlobalData.sessionIdleTime);
    } else {
        (void) strcpy(cmdbuff, "DELETE FROM ngxsessionmgr.sessions "
                               "WHERE expires < NOW()");
    }
    if (WXDBConnection_Execute(dbconn, cmdbuff) < 0) {
        WXLog_Error("Unexpected error purging historical sessions: %s",
                    WXDB_GetLastErrorMessage(dbconn));
    } else {
        WXLog_Info("Purged %d expired session instances",
                   (int) WXDBConnection_RowsModified(dbconn));
    }

    rs = WXDBConnection_ExecuteQuery(dbconn,
                        "SELECT user_id, session_id, source_ipaddr, "
                               "FLOOR(EXTRACT(epoch from established)), "
                               "FLOOR(EXTRACT(epoch from expires)), "
                               "attributes, "
                               "FLOOR(EXTRACT(epoch from "
                                   "COALESCE(last_access, established))) "
                        "FROM ngxsessionmgr.sessions");
    if (rs == NULL) {
        WXLog_Error("Unexpected error reading existing sessions: %s",
                    WXDB_GetLastErrorMessage(dbconn));
    } else {
        while (WXDBResultSet_NextRow(rs)) {
            cnt++;
            session = (NGXMGRSession *) WXCalloc(sizeof(NGXMGRSession));
            if (session == NULL) break;
            session->userId = atol(WXDBResultSet_ColumnData(rs, 0));

            val = WXDBResultSet_ColumnData(rs, 1);
            session->sessionId = (char *) WXMalloc(strlen(val) + 1);
            if (session->sessionId == NULL) {
                _destroySession(session);
                session = NULL;
                break;
            }
            (void) strcpy(session->sessionId, val);

            val = WXDBResultSet_ColumnData(rs, 2);
            session->sourceIpAddr = (char *) WXMalloc(strlen(val) + 1);
            if (session->sourceIpAddr == NULL) {
                _destroySession(session);
                session = NULL;
                break;
            }
            (void) strcpy(session->sourceIpAddr, val);

            session->established = atoll(WXDBResultSet_ColumnData(rs, 3));
            session->lastAccess = session->lastPersist =
                       atoll(WXDBResultSet_ColumnData(rs, 6));
            session->expiry = atoll(WXDBResultSet_ColumnData(rs, 4));

            val = WXDBResultSet_ColumnData(rs, 5);
            if (strncmp(val, "\\x", 2) != 0) {
                WXLog_Error("Invalid binary attribute format result: %s", val);
            } else {
                val += 2;
                if (WXBuffer_Pack(&session->attributes, "H*", val) == NULL) {
                    _destroySession(session);
                    session = NULL;
                    break;
                }
            }

            if (!WXHash_InsertEntry(&sessions, session->sessionId, session,
                                    NULL, NULL, WXHash_StrHashFn,
                                    WXHash_StrEqualsFn)) {
                _destroySession(session);
                session = NULL;
                break;
            }
        }
        if (cnt != 0) {
            if (session == NULL) {
                WXLog_Error("Memory allocation failure loading sessions");
            }
            WXLog_Info("Recovered %d sessions from database", (int) cnt);
        }
        WXDBResultSet_Close(rs);
    }

    /* Always put your toys away */
    NGXMGR_ReturnDBConnection(dbconn);
}

/* Looks like base-64 but it's not */
static uint8_t encbytes[] = { 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H',
                              'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P',
                              'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X',
                              'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f',
                              'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n',
                              'o', 'p', 'q', 'r', 's', 't', 'u', 'v',
                              'w', 'x', 'y', 'z', '0', '1', '2', '3',
                              '4', '5', '6', '7', '8', '9', '_', '.' };

/* Generate a session identifier string based on configuration */
/* TODO - should this validate the non-existence of duplicate session hash */
char *NGXMGR_GenerateSessionId(int idlen) {
    int idx, dlen =  3 * (idlen / 4) + 3;
    uint8_t *ptr, *str, *retval;
    uint32_t datum;

    /* Initialize as best as possible the OpenSSL random buffer */
    for (idx = 0; idx < 8; idx++) {
        if (RAND_status() == 1) break;
        if (RAND_poll() == 0) break;
    }

    /* In place 64-bit random encoding, sort of */
    retval = (uint8_t *) WXMalloc(idlen + 5);
    if (retval == NULL) return NULL;
    if (RAND_bytes(retval, dlen) != 1) {
        /* Enforce secure random only */
        WXLog_Error("Unable to obtain secure random data for session id");
        WXFree(retval);
        return NULL;
    }
    ptr = retval + dlen - 1;
    str = retval + 4 * (dlen / 3) - 1;
    while (ptr >= retval) {
        datum = *(ptr--) << 0x10;
        datum += *(ptr--) << 0x08;
        datum += *(ptr--);
        *(str--) = encbytes[(datum >> 18) & 0x3F];
        *(str--) = encbytes[(datum >> 12) & 0x3F];
        *(str--) = encbytes[(datum >> 6) & 0x3F];
        *(str--) = encbytes[datum & 0x3F];
    }
    /* Thanks Microsoft, make sure first digit is a letter */
    retval[0] = encbytes[retval[0] % 52];
    retval[idlen] = '\0';

    return retval;
}

/**
 * Based on the request id, generate a deterministic token in a form similar
 * to above that can be used to verify the integrity of a negotiated login.
 *
 * @param key The (secret) key for the hash.
 * @param keyLen The number of bytes in the key.
 * @param data The (text/id) data to derive the identifier from.
 * @param idlen The length of the identifier to generate.
 * @return The allocated identifier or NULL on memory/hash failure.
 */
char *NGXMGR_DeriveLoginToken(const uint8_t *key, int keyLen,
                              const char *data, int idlen) {
    uint8_t block[EVP_MAX_MD_SIZE];
    size_t dlen = strlen(data);
    uint8_t *input, *retval;
    unsigned int blen;
    uint32_t ctr = 0;
    int idx = 0, idy;

    input = (uint8_t *) WXMalloc(dlen + 4);
    if (input == NULL) return NULL;
    (void) memcpy(input + 4, data, dlen);
    retval = (uint8_t *) WXMalloc(idlen + 1);
    if (retval == NULL) {
        WXFree(input);
        return NULL;
    }

    /* Lead with a counter, never 'S' like the request id hash (same key) */
    while (idx < idlen) {
        input[0] = (ctr >> 24) & 0xFF;
        input[1] = (ctr >> 16) & 0xFF;
        input[2] = (ctr >> 8) & 0xFF;
        input[3] = ctr & 0xFF;
        ctr++;
        if (HMAC(EVP_sha256(), key, keyLen, input, dlen + 4,
                 block, &blen) == NULL) {
            WXLog_Error("Unable to compute keyed hash for derived id");
            WXFree(retval);
            WXFree(input);
            return NULL;
        }

        /* Same encoding (and leading letter) as the random version */
        for (idy = 0; (idy < blen) && (idx < idlen); idy++) {
            if (idx == 0) {
                retval[idx++] = encbytes[block[idy] % 52];
            } else {
                retval[idx++] = encbytes[block[idy] & 0x3F];
            }
        }
    }
    retval[idlen] = '\0';
    WXFree(input);

    return (char *) retval;
}

/* Fiber method to flush underlying database record */
static void flushSessionRecord(void *arg) {
    NGXMGRSession *session = (NGXMGRSession *) arg;
    WXDBConnection *dbconn;
    WXDBStatement *stmt;

    /* Delete the associated session record */
    dbconn = NGXMGR_ObtainDBConnection();
    if (dbconn == NULL) {
        WXLog_Error("Failed to obtain connection to flush session");
    } else {
        stmt = WXDBConnection_Prepare(dbconn,
                                      "DELETE FROM ngxsessionmgr.sessions "
                                      "WHERE session_id = ?");
        if ((stmt == NULL) ||
                (WXDBStatement_BindString(stmt, 0,
                                          session->sessionId) != WXDRC_OK) ||
                (WXDBStatement_Execute(stmt) != WXDRC_OK)) {
            WXLog_Error("Unexpected error purging historical sessions: %s",
                        WXDB_GetLastErrorMessage((stmt != NULL) ?
                                            (void *) stmt : (void *) dbconn));
        }
        if (stmt != NULL) WXDBStatement_Close(stmt);

        NGXMGR_ReturnDBConnection(dbconn);
    }

    /* Regardless of database outcome, clean up memory record */
    _destroySession(session);

    return;
}

/* Fiber method to persist the session last access time */
static void touchSessionRecord(void *arg) {
    char *sessionId = (char *) arg;
    WXDBConnection *dbconn;
    WXDBStatement *stmt;

    dbconn = NGXMGR_ObtainDBConnection();
    if (dbconn == NULL) {
        WXLog_Error("Failed to obtain connection to refresh session");
    } else {
        stmt = WXDBConnection_Prepare(dbconn,
                                      "UPDATE ngxsessionmgr.sessions "
                                      "SET last_access = NOW() "
                                      "WHERE session_id = ?");
        if ((stmt == NULL) ||
                (WXDBStatement_BindString(stmt, 0, sessionId) != WXDRC_OK) ||
                (WXDBStatement_Execute(stmt) != WXDRC_OK)) {
            WXLog_Error("Unexpected error refreshing session record: %s",
                        WXDB_GetLastErrorMessage((stmt != NULL) ?
                                            (void *) stmt : (void *) dbconn));
        }
        if (stmt != NULL) WXDBStatement_Close(stmt);

        NGXMGR_ReturnDBConnection(dbconn);
    }

    WXFree(sessionId);
}

/* Validate the indicated session, taking lifespan and source IP into account */
int NGXMGR_ValidateSession(char *sessionId, char *sourceIpAddr,
                           int profileIPLocked, WXBuffer *attrs) {
    time_t currentTm = time((time_t *) NULL);
    NGXMGRSession *session = NULL;
    char *touchSessionId = NULL;
    int sessionIsValid = FALSE;

    /* No session provided, never match (even if an empty id exists) */
    if ((sessionId == NULL) || (*sessionId == '\0')) return FALSE;

    /* Pretty straightforward, lookup/validate under global MT lock */
    (void) WXThread_MutexLock(&sessionsLock);
    session = WXHash_GetEntry(&sessions, sessionId, WXHash_StrHashFn,
                              WXHash_StrEqualsFn);
    if (session != NULL) {
        if (currentTm > session->expiry) {
            /* Max session lifespan */
            NGXMGR_SessionLog("[%.8s...:%s] session expired",
                              sessionId, sourceIpAddr);
            sessionIsValid = FALSE;
        } else if ((GlobalData.sessionIdleTime > 0) &&
                       ((currentTm - session->lastAccess) >
                                         (time_t) GlobalData.sessionIdleTime)) {
            /* Idle timeout */
            NGXMGR_SessionLog("[%.8s...:%s] idle session timeout",
                              sessionId, sourceIpAddr);
            sessionIsValid = FALSE;
        } else if (GlobalData.sessionIPLocked || profileIPLocked) {
            /* Session is valid only if IP address has not changed */
            sessionIsValid = (strcmp(session->sourceIpAddr, sourceIpAddr) == 0);
            if (!sessionIsValid) {
                NGXMGR_SessionLog("[%.8s...:%s] session moved (was %s)",
                                  sessionId, sourceIpAddr,
                                  session->sourceIpAddr);
            }
        } else {
            /* Session is valid, even if on the move */
            sessionIsValid = TRUE;
        }
    }

    if (sessionIsValid) {
        /* Copy attributes response */
        if (WXBuffer_Duplicate(attrs, &(session->attributes)) == NULL) {
            /* Things are going very bad, just avoid a crash */
            (void) WXThread_MutexUnlock(&sessionsLock);
            return FALSE;
        }

        /* Update last access time (presuming validate is bound to that) */
        session->lastAccess = currentTm;

        /* Periodically push the access time out for restart/idle tracking */
        if ((GlobalData.dbConnPool != NULL) && (session->userId >= 0) &&
                ((currentTm - session->lastPersist) >=
                                          SESSION_PERSIST_INTERVAL)) {
            touchSessionId = (char *) WXStrDup(session->sessionId);
            if (touchSessionId != NULL) session->lastPersist = currentTm;
        }
    } else if (session != NULL) {
        /* Remove the entry under lock if defined but invalid */
        (void) WXHash_RemoveEntry(&sessions, sessionId, NULL, NULL,
                                  WXHash_StrHashFn, WXHash_StrEqualsFn);
    }
    (void) WXThread_MutexUnlock(&sessionsLock);

    /* Handle cleanup (including database flush) outside of lock */
    if ((!sessionIsValid) && (session != NULL)) {
        if (GlobalData.dbConnPool == NULL) {
            /* No database information, just tidy up */
            _destroySession(session);
        } else {
            /* Asynchronously discard the database session record */
            if (GMPS_Start(flushSessionRecord, session) == NULL) {
                WXLog_Error("Failed to issue fiber for session flush");
                _destroySession(session);
            }
        }
    }
    if (touchSessionId != NULL) {
        if (GMPS_Start(touchSessionRecord, touchSessionId) == NULL) {
            WXLog_Error("Failed to issue fiber for session refresh");
            WXFree(touchSessionId);
        }
    }

    return sessionIsValid;
}

/* Terminate the session for the reason, returns TRUE if actually found */
int NGXMGR_TerminateSession(char *sessionId, const char *reason) {
    NGXMGRSession *session;

    if ((sessionId == NULL) || (*sessionId == '\0')) return FALSE;

    /* Check/remove under lock, cleanup on your own time */
    (void) WXThread_MutexLock(&sessionsLock);
    session = WXHash_GetEntry(&sessions, sessionId, WXHash_StrHashFn,
                              WXHash_StrEqualsFn);
    if (session != NULL) {
        (void) WXHash_RemoveEntry(&sessions, sessionId, NULL, NULL,
                                  WXHash_StrHashFn, WXHash_StrEqualsFn);
    }
    (void) WXThread_MutexUnlock(&sessionsLock);
    if (session == NULL) return FALSE;

    NGXMGR_SessionLog("[%.8s...:%s] %s", session->sessionId,
                      session->sourceIpAddr, reason);
    if (GlobalData.dbConnPool == NULL) {
        _destroySession(session);
    } else if (GMPS_Start(flushSessionRecord, session) == NULL) {
        WXLog_Error("Failed to issue fiber for session flush");
        _destroySession(session);
    }

    return TRUE;
}

/* Terminate sessions of users deactivated in the database */
static void releaseInactiveSessions() {
    WXDBConnection *dbconn;
    WXDBResultSet *rs;
    const char *val;
    int cnt = 0;

    dbconn = NGXMGR_ObtainDBConnection();
    if (dbconn == NULL) {
        WXLog_Error("Failed to obtain connection to check inactive users");
        return;
    }

    /* Query possibilities, destroy locally (shared tables) */
    rs = WXDBConnection_ExecuteQuery(dbconn,
                        "SELECT s.session_id "
                        "FROM ngxsessionmgr.sessions s "
                            "JOIN ngxsessionmgr.users u "
                                "ON (u.user_id = s.user_id) "
                        "WHERE NOT u.active");
    if (rs == NULL) {
        WXLog_Error("Unexpected error reading inactive user sessions: %s",
                    WXDB_GetLastErrorMessage(dbconn));
    } else {
        while (WXDBResultSet_NextRow(rs)) {
            val = WXDBResultSet_ColumnData(rs, 0);
            if (NGXMGR_TerminateSession((char *) val,
                                        "user deactivated")) cnt++;
        }
        WXDBResultSet_Close(rs);
    }

    NGXMGR_ReturnDBConnection(dbconn);
    if (cnt != 0) WXLog_Info("Released %d deactivated user sessions", cnt);
}

/* Context and callback for collecting the expired session list */
typedef struct {
    time_t currentTm;
    NGXMGRSession *expired;
} ExpiryContext;

static int expiryScanner(WXHashTable *table, void *key, void *object,
                         void *userData) {
    NGXMGRSession *session = (NGXMGRSession *) object;
    ExpiryContext *ctx = (ExpiryContext *) userData;

    if ((ctx->currentTm > session->expiry) ||
            ((GlobalData.sessionIdleTime > 0) &&
                 ((ctx->currentTm - session->lastAccess) >
                                        (time_t) GlobalData.sessionIdleTime))) {
        session->expiryNext = ctx->expired;
        ctx->expired = session;
    }

    return 0;
}

/**
 * Fiber method to sweep the sessions table and clean up sessions that are
 * expired, have idle timeout or where users have been deactivated.
 */
void NGXMGR_ExpireSessions() {
    NGXMGRSession *session, *next;
    ExpiryContext ctx;
    int cnt = 0;

    ctx.currentTm = time((time_t *) NULL);
    ctx.expired = NULL;

    /* Under lock, just collect and delist the expired sessions */
    (void) WXThread_MutexLock(&sessionsLock);
    if (sessions.entries != NULL) {
        (void) WXHash_Scan(&sessions, expiryScanner, &ctx);
    }
    session = ctx.expired;
    while (session != NULL) {
        (void) WXHash_RemoveEntry(&sessions, session->sessionId, NULL, NULL,
                                  WXHash_StrHashFn, WXHash_StrEqualsFn);
        session = session->expiryNext;
    }
    (void) WXThread_MutexUnlock(&sessionsLock);

    /* And now destroy the session database records/instances */
    session = ctx.expired;
    while (session != NULL) {
        next = session->expiryNext;
        cnt++;
        if (ctx.currentTm > session->expiry) {
            NGXMGR_SessionLog("[%.8s...:%s] session expired (sweep)",
                              session->sessionId, session->sourceIpAddr);
        } else {
            NGXMGR_SessionLog("[%.8s...:%s] idle session timeout (sweep)",
                              session->sessionId, session->sourceIpAddr);
        }
        if (GlobalData.dbConnPool == NULL) {
            _destroySession(session);
        } else if (GMPS_Start(flushSessionRecord, session) == NULL) {
            WXLog_Error("Failed to issue fiber for session flush");
            _destroySession(session);
        }
        session = next;
    }
    if (cnt != 0) WXLog_Info("Swept %d expired/idle sessions", cnt);

    /* Deactivation of users is only known through the database */
    if (GlobalData.dbConnPool != NULL) releaseInactiveSessions();
}

/* Scanning encoder for the session attributes */
static int encodeAttribute(WXDictionary *dict, const char *key,
                           const char *val, void *userData) {
    WXBuffer *buffer = (WXBuffer *) userData;
    size_t klen = strlen(key), vlen = strlen(val), offset, idx;
    uint8_t *ptr;

    offset = buffer->length;
    if (WXBuffer_Pack(buffer, "na*cna*c",
                      (uint16_t) klen, key, (uint8_t) 0,
                      (uint16_t) vlen, val, (uint8_t) 0) == NULL) return TRUE;

    /* Discard control characters (other than tab), avoid header injection */
    ptr = buffer->buffer + offset + 2;
    for (idx = 0; idx < klen; idx++, ptr++) {
        if (((*ptr < 0x20) && (*ptr != '\t')) || (*ptr == 0x7F)) *ptr = ' ';
    }
    ptr += 3;
    for (idx = 0; idx < vlen; idx++, ptr++) {
        if (((*ptr < 0x20) && (*ptr != '\t')) || (*ptr == 0x7F)) *ptr = ' ';
    }

    return FALSE;
}

/* Allocate a session instance, based on external authentication actions */
/* Note: this method must be on a fiber if database access is enabled */
void NGXMGR_AllocateNewSession(int userId, char *sourceIpAddr, time_t expiry,
                               WXDictionary *attributes, char *destURL,
                               NGXModuleConnection *conn,
                               NGXMGR_CompleteSessionHandler handler) {
    NGXMGRSession *session;
    WXDBConnection *dbconn;
    WXDBStatement *stmt;
    char *ptr, *hattrs;
    int idx, lifespan;

    /* Build the session tracking instance */
    if (destURL == NULL) destURL = "/index.html";
    session = (NGXMGRSession *) WXCalloc(sizeof(NGXMGRSession));
    if (session == NULL) goto memfail;
    session->sessionId = NGXMGR_GenerateSessionId(GlobalData.sessionIdLen);
    if (session->sessionId == NULL) goto memfail;
    session->sourceIpAddr = (char *) WXMalloc(strlen(sourceIpAddr) + 1);
    if (session->sourceIpAddr == NULL) goto memfail;
    (void) strcpy(session->sourceIpAddr, sourceIpAddr);
    session->established = session->lastAccess = session->lastPersist =
                                                      time((time_t *) NULL);
    if (GlobalData.sessionLifespan >= 0) {
        session->expiry = session->established + GlobalData.sessionLifespan;
    } else {
        /* 100 years oughtta do it */
        session->expiry = session->established + 100L * 365 * 86400;
    }
    if ((expiry > 0) && (expiry < session->expiry)) session->expiry = expiry;

    /* Assemble the attributes buffer, starting with the session id */
    if (WXBuffer_Init(&(session->attributes), 1024) == NULL) goto memfail;
    if (encodeAttribute(NULL, "sid", session->sessionId,
                        &(session->attributes))) goto memfail;
    if (WXDict_Scan(attributes, encodeAttribute, 
                    &(session->attributes))) goto memfail;

    /* Record it appropriately, if database/user context is enabled */
    /* Just discard persistence in case of error */
    if ((GlobalData.dbConnPool != NULL) && (userId >= 0)) {
        dbconn = NGXMGR_ObtainDBConnection();
        if (dbconn == NULL) {
            WXLog_Error("Failed to obtain connection to record session");
        } else {
            /* Attributes are bound as hex text, decoded into the bytea */
            hattrs = (char *) WXMalloc(session->attributes.length * 2 + 1);
            if (hattrs == NULL) {
                NGXMGR_ReturnDBConnection(dbconn);
                goto memfail;
            }
            ptr = hattrs;
            for (idx = 0; idx < session->attributes.length; idx++) {
                (void) sprintf(ptr, "%02x", session->attributes.buffer[idx]);
                ptr += 2;
            }
            *ptr = '\0';

            /* All values are bound, source address is from the request */
            lifespan = (int) (session->expiry - session->established);
            stmt = WXDBConnection_Prepare(dbconn,
                                "INSERT INTO ngxsessionmgr.sessions ("
                                    "user_id, session_id, source_ipaddr, "
                                    "established, expires, attributes, "
                                    "last_access) "
                                "VALUES (?, ?, ?, NOW(), "
                                         "NOW() + CAST(? AS INTEGER) * "
                                             "INTERVAL '1 second', "
                                         "DECODE(?, 'hex'), NOW())");
            if ((stmt == NULL) ||
                    (WXDBStatement_BindInt(stmt, 0, userId) != WXDRC_OK) ||
                    (WXDBStatement_BindString(stmt, 1,
                                    session->sessionId) != WXDRC_OK) ||
                    (WXDBStatement_BindString(stmt, 2,
                                    session->sourceIpAddr) != WXDRC_OK) ||
                    (WXDBStatement_BindInt(stmt, 3, lifespan) != WXDRC_OK) ||
                    (WXDBStatement_BindString(stmt, 4,
                                              hattrs) != WXDRC_OK) ||
                    (WXDBStatement_Execute(stmt) != WXDRC_OK)) {
                WXLog_Error("Unexpected error inserting session record: %s",
                            WXDB_GetLastErrorMessage((stmt != NULL) ?
                                             (void *) stmt : (void *) dbconn));
            }
            if (stmt != NULL) WXDBStatement_Close(stmt);
            WXFree(hattrs);

            stmt = WXDBConnection_Prepare(dbconn,
                                "INSERT INTO ngxsessionmgr.access ("
                                    "user_id, session_id, source_ipaddr, "
                                    "accessed) "
                                "VALUES (?, ?, ?, NOW())");
            if ((stmt == NULL) ||
                    (WXDBStatement_BindInt(stmt, 0, userId) != WXDRC_OK) ||
                    (WXDBStatement_BindString(stmt, 1,
                                    session->sessionId) != WXDRC_OK) ||
                    (WXDBStatement_BindString(stmt, 2,
                                    session->sourceIpAddr) != WXDRC_OK) ||
                    (WXDBStatement_Execute(stmt) != WXDRC_OK)) {
                WXLog_Error("Unexpected error inserting access record: %s",
                            WXDB_GetLastErrorMessage((stmt != NULL) ?
                                             (void *) stmt : (void *) dbconn));
            }
            if (stmt != NULL) WXDBStatement_Close(stmt);

            NGXMGR_ReturnDBConnection(dbconn);
        }
    }

    /* Update the in-memory hashtable of the sessions manager */
    (void) WXThread_MutexLock(&sessionsLock);
    if (!WXHash_InsertEntry(&sessions, session->sessionId, session,
                            NULL, NULL, WXHash_StrHashFn,
                            WXHash_StrEqualsFn)) {
        WXLog_Error("Failed to record session in global validation cache");
        (void) WXThread_MutexUnlock(&sessionsLock);
        if (GlobalData.dbConnPool != NULL) (void) flushSessionRecord(session);
        (*handler)(conn, NULL, NULL, destURL);
        return;
    }

    /* Track for audit and debugging */
    NGXMGR_SessionLog("[%.8s...:%s] session established (expiry: %lld s)",
                      session->sessionId, sourceIpAddr,
                      (long long) (session->expiry - session->established));

    /* Note: callback handler must not block, under session lock! */
    (*handler)(conn, session->sessionId, &(session->attributes), destURL);
    (void) WXThread_MutexUnlock(&sessionsLock);

    return;

memfail:
    WXLog_Error("Memory allocation failure on creating session record");
    _destroySession(session);
    (*handler)(conn, NULL, NULL, destURL);
}
