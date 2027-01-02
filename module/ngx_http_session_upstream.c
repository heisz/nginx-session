/*
 * Custom NGINX upstream implementation for binary manager communication.
 *
 * Copyright (C) 2018-2027 J.M. Heisz.  All Rights Reserved.
 * See the LICENSE file accompanying the distribution your rights to use
 * this software.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include "ngx_http_session_module.h"
#include "messages.h"

/**
 * Callback method to handle the initial outbound request to the session
 * manager instance.
 *
 * @param req The associated HTTP request instance (must have an underlying
 *            manager request context bound to it).
 * @return Suitable NGX_* response code for the main engine.
 */
static ngx_int_t ngx_http_session_create_request(ngx_http_request_t *req) {
    ngx_http_session_request_ctx_t *ctx;
    ngx_chain_t *chn, *lnk;
    ngx_int_t blen = 0;
    ngx_buf_t *buff;
    uint8_t cmd;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                   "*** session manager: creating upstream request");

    /* Need the original request context for the send data */
    ctx = ngx_http_get_module_ctx(req, ngx_http_session_module);
    cmd = *(ctx->request_content);

    /* Only actions consume the body, others leave it for the redirect */
    if ((cmd == NGXMGR_SESSION_ACTION) && (req->request_body != NULL)) {
        /* Verify body content availability (memory) and compute net length */
        /* Not clear if content_length_n is updated by NGINX, follow examples */
        if (req->request_body->temp_file != NULL) {
            ngx_log_error(NGX_LOG_ERR, req->connection->log, 0,
                          "Session POST actions must fit into memory buffer, "
                          "adjust client_body_buffer_size > [%d bytes]",
                          (int) req->headers_in.content_length_n);
            return NGX_HTTP_INSUFFICIENT_STORAGE;
        }

        lnk = req->request_body->bufs;
        while (lnk != NULL) {
            blen += ngx_buf_size(lnk->buf);
            lnk = lnk->next;
        }
    }

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                   "*** session manager: request data %d bytes", (int) blen);

    /* Check for protocol overflow (24 bit length) */
    if ((ctx->request_length - 4 + blen) > 0x00FFFFFF) {
        ngx_log_error(NGX_LOG_ERR, req->connection->log, 0,
                      "Session request too large for manager protocol");
        return NGX_HTTP_REQUEST_ENTITY_TOO_LARGE;
    }

    /* Create a buffer instance and populate it with the original request */
    buff = ngx_create_temp_buf(req->pool, ctx->request_length + blen);
    if (buff == NULL) return NGX_ERROR;
    buff->last = ngx_copy(buff->last, ctx->request_content,
                          ctx->request_length);

    /* Append body content as provided, rewriting length */
    if (blen != 0) {
        lnk = req->request_body->bufs;
        while (lnk != NULL) {
            buff->last = ngx_copy(buff->last, lnk->buf->pos,
                                  ngx_buf_size(lnk->buf));
            lnk = lnk->next;
        }

        *((uint32_t *) buff->pos) = htonl(ngx_buf_size(buff) - 4);
        *(buff->pos) = cmd;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                   "*** session manager: chaining outbound buffer: %d bytes",
                   (int) ngx_buf_size(buff));

    /* Build a buffer chain with the allocated buffer as content */
    chn = ngx_alloc_chain_link(req->pool);
    if (chn == NULL) return NGX_ERROR;
    chn->buf = buff;
    chn->next = NULL;

    /* And attach it to the upstream pending requests */
    req->upstream->request_bufs = chn;

    return NGX_OK;
}

/**
 * Handle state re-initialization on a connection failure with the upstream
 * instance.  The session manager integration maintains no request state
 * outside of the full request setup, so this method does nothing.
 *
 * @param req The associated HTTP request instance (must have an underlying
 *            manager request context bound to it).
 * @return Suitable NGX_* response code for the main engine.
 */
static ngx_int_t ngx_http_session_reinit_request(ngx_http_request_t *req) {
    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                   "*** session manager: reinitialize request");

    return NGX_OK;
}

/* Note, this needs to align exactly with the enumeration */
#if (NGX_DEBUG)
static char *ngx_https_session_rcstr[] = {
    "response_pending", "session_invalid", "session_continue",
    "session_establish", "external_redirect", "login_redirect",
    "content_response", "error_response", "status_content",
    "session_logout", "unknown"
};
#endif

/* Fixed attributes of the pending login cookie, cross-site for IdP POST */
#define NGX_HTTP_SESSION_REQ_COOKIE_ATTRS \
                     "; Path=/; HttpOnly; Secure; SameSite=None"
#define NGX_HTTP_SESSION_REQ_COOKIE_CLEAR "; Max-Age=0"

/* Add a pending login cookie set/clear header */
static ngx_int_t ngx_http_session_req_cookie(ngx_http_request_t *req,
                                             ngx_str_t *name,
                                             u_char *token, uint16_t len) {
    ngx_table_elt_t *hdr;
    u_char *ptr;

    hdr = ngx_list_push(&(req->headers_out.headers));
    if (hdr == NULL) return NGX_ERROR;
    hdr->hash = 1;
    ngx_str_set(&(hdr->key), "Set-Cookie");
    hdr->value.len = name->len + 1 + len +
                         sizeof(NGX_HTTP_SESSION_REQ_COOKIE_ATTRS) - 1;
    if (len == 0) {
        hdr->value.len += sizeof(NGX_HTTP_SESSION_REQ_COOKIE_CLEAR) - 1;
    }
    hdr->value.data = ngx_pnalloc(req->pool, hdr->value.len);
    if (hdr->value.data == NULL) return NGX_ERROR;
    ptr = ngx_cpymem(hdr->value.data, name->data, name->len);
    *(ptr++) = (u_char) '=';
    ptr = ngx_cpymem(ptr, token, len);
    ptr = ngx_cpymem(ptr, NGX_HTTP_SESSION_REQ_COOKIE_ATTRS,
                     sizeof(NGX_HTTP_SESSION_REQ_COOKIE_ATTRS) - 1);
    if (len == 0) {
        ptr = ngx_cpymem(ptr, NGX_HTTP_SESSION_REQ_COOKIE_CLEAR,
                         sizeof(NGX_HTTP_SESSION_REQ_COOKIE_CLEAR) - 1);
    }

    return NGX_OK;
}

/* Expire the session cookie (logout), same attributes as when established */
static ngx_int_t ngx_http_session_clear_cookie(
                                       ngx_http_request_t *req,
                                       ngx_http_session_loc_conf_t *slcf) {
    ngx_table_elt_t *hdr;
    u_char *ptr;

    hdr = ngx_list_push(&(req->headers_out.headers));
    if (hdr == NULL) return NGX_ERROR;
    hdr->hash = 1;
    ngx_str_set(&(hdr->key), "Set-Cookie");
    hdr->value.len = slcf->cookie_name.len + 9 + slcf->cookie_flags.len +
                         sizeof(NGX_HTTP_SESSION_REQ_COOKIE_CLEAR) - 1;
    hdr->value.data = ngx_pnalloc(req->pool, hdr->value.len);
    if (hdr->value.data == NULL) return NGX_ERROR;
    ptr = ngx_cpymem(hdr->value.data, slcf->cookie_name.data,
                     slcf->cookie_name.len);
    ptr = ngx_cpymem(ptr, "=; Path=/", 9);
    if (slcf->cookie_flags.len != 0) {
        ptr = ngx_cpymem(ptr, slcf->cookie_flags.data, slcf->cookie_flags.len);
    }
    ptr = ngx_cpymem(ptr, NGX_HTTP_SESSION_REQ_COOKIE_CLEAR,
                     sizeof(NGX_HTTP_SESSION_REQ_COOKIE_CLEAR) - 1);

    return NGX_OK;
}

/* Validator for incoming string sequences (URL and variables) */
/* Rejects control characters (other than tab) to avoid header injection */
static ngx_int_t ngx_http_session_validate_strlist(u_char *ptr, uint32_t len,
                                                   uint16_t *first) {
    ngx_int_t cnt = 0;
    uint16_t l, idx;
    u_char ch;

    while (len > 3) {
        l = ntohs(*((uint16_t *) ptr));
        if (l > (len - 3)) return -1;
        ptr += 2;
        for (idx = 0; idx < l; idx++) {
            ch = ptr[idx];
            if (((ch < 0x20) && (ch != '\t')) || (ch == 0x7F)) return -1;
        }
        ptr += l;
        if (*(ptr++) != '\0') return -1;
        len -= l + 3;
        if (((cnt++) == 0) && (first != NULL)) *first = l;
    }
    if (len != 0) return -1;
    return cnt;
}

/* Validate session id from manager to avoid cookie corruption */
ngx_int_t ngx_http_session_valid_id(u_char *ptr, uint16_t len) {
    u_char ch;

    while (len-- > 0) {
        ch = *(ptr++);
        if (((ch < 'A') || (ch > 'Z')) && ((ch < 'a') || (ch > 'z')) &&
                ((ch < '0') || (ch > '9')) && (ch != '_') && (ch != '.')) {
            return NGX_FALSE;
        }
    }

    return NGX_TRUE;
}

/**
 * Ugh, another long problem with a somewhat ugly solution.  Originally the
 * idea was to store the attributes in the module context.  However, when an
 * internal redirect (either @ or an explicit URI) occurs, the Nginx core
 * flushes all module context references in preparation for a new processing
 * chain.  For the upstream header variables, this works because the upstream
 * reference is persisted.  But injecting fake headers into the upstream isn't
 * much better and won't work if local caching is put in place to extract
 * session details without manager communication.  So the next best thing is
 * to add the attributes to the request cleanup managed chain and identify it
 * by the cleanup handler.
 */
static void ngx_http_session_attribute_cleaner(void *data) {
    /* Nothing to do, allocated from request pool, I'm just the marker */
}

ngx_int_t ngx_http_session_push_attributes(ngx_http_request_t *req,
                                           ngx_str_t *attrs) {
    ngx_http_cleanup_t *rec = req->cleanup;

    /* Create a bundled string value for the attribute list */
    ngx_str_t *data = (ngx_str_t *) ngx_palloc(req->pool,
                                               sizeof(ngx_str_t) + attrs->len);
    if (data == NULL) return NGX_ERROR;
    data->data = ((u_char *) data) + sizeof(ngx_str_t);
    data->len = attrs->len;
    ngx_memcpy(data->data, attrs->data, attrs->len);

    /* Find an existing record, in case of update */
    while (rec != NULL) {
        if (rec->handler == &ngx_http_session_attribute_cleaner) break;
        rec = rec->next;
    }

    if (rec != NULL) {
        rec->data = data;
    } else {
        rec = ngx_palloc(req->pool, sizeof(ngx_http_cleanup_t));
        if (rec == NULL) return NGX_ERROR;

        rec->handler = &ngx_http_session_attribute_cleaner;
        rec->data = data;
        rec->next = req->cleanup;
        req->cleanup = rec;
    }

    return NGX_OK;
}

ngx_str_t *ngx_http_get_session_attributes(ngx_http_request_t *req) {
    ngx_http_cleanup_t *rec = req->cleanup;

    while (rec != NULL) {
        if (rec->handler == &ngx_http_session_attribute_cleaner) {
            return (ngx_str_t *) rec->data;
        }
        rec = rec->next;
    }

    return NULL;
}

/**
 * Parse the response information from the manager, translating it into
 * an upstream response for handing off/back to the module instance.
 *
 * @param req The associated HTTP request instance (must have an underlying
 *            manager request context bound to it).
 * @return Suitable NGX_* response code for the main engine.
 */
static ngx_int_t ngx_http_session_process_header(ngx_http_request_t *req) {
    ngx_http_upstream_t *upstr = req->upstream;
    ngx_http_session_request_ctx_t *ctx =
                        ngx_http_get_module_ctx(req, ngx_http_session_module);
    uint16_t type_len, url_len, id_len, tkn_len;
    uint32_t resp_len, buff_len, offset;
    ngx_table_elt_t *sess_hdr;
    ngx_int_t cnt, completed;
    ngx_str_t attributes;
    u_char *ptr, code;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                   "*** session manager: process header");

    /* Read again until entire binary header can be processed */
    buff_len = upstr->buffer.last - upstr->buffer.pos;
    if (buff_len < 4) return NGX_AGAIN;
    resp_len = ntohl(*((uint32_t *) upstr->buffer.pos)) & 0x00FFFFFF;
    code = *(upstr->buffer.pos);
    upstr->length = resp_len + 4;

    /* Capture completed state (for reuse), filter will complete if extended */
    completed = (buff_len == resp_len + 4);

    if (code >= NGXMGR_ERROR_UNKNOWN) code = NGXMGR_ERROR_UNKNOWN;
    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                   "*** session manager: manager response %s: %d bytes",
                   ngx_https_session_rcstr[code], (int) resp_len);

    /* Five types of responses, the key one being the continue redirect! */
    if (code == NGXMGR_SESSION_INVALID) {
        /* Full response is required (but should be here, being empty) */
        if (buff_len < resp_len + 4) return NGX_AGAIN;

        /*
         * See note below, also would have liked to return DECLINED so that
         * the upstream could fall through in this case, no such luck.  Either
         * switch to the target or issue an unauthorized error condition.
         */
        if (ctx->slcf->invalid_redirect_target.data == NULL) {
            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                           "*** session manager: invalid sessn, unauthorized");

            /* TODO - should we inject page content for display? */
            upstr->headers_in.content_length_n = 0;
            upstr->headers_in.status_n = NGX_HTTP_UNAUTHORIZED;
            upstr->buffer.pos += 4 + resp_len;
            upstr->keepalive = completed;
            return NGX_OK;
        } else {
            ngx_log_debug2(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                           "*** session manager: invalid sessn, redirect %*s",
                           (int) ctx->slcf->invalid_redirect_target.len,
                           ctx->slcf->invalid_redirect_target.data);

            upstr->headers_in.x_accel_redirect =
                               ngx_list_push(&(upstr->headers_in.headers));
            if (upstr->headers_in.x_accel_redirect == NULL) return NGX_ERROR;
            upstr->headers_in.x_accel_redirect->hash = 1;
            ngx_str_set(&(upstr->headers_in.x_accel_redirect->key),
                        "X-Accel-Redirect");
            upstr->headers_in.x_accel_redirect->value =
                                    ctx->slcf->invalid_redirect_target;
            upstr->headers_in.content_length_n = 0;
            upstr->headers_in.status_n = NGX_HTTP_OK;
            upstr->buffer.pos += 4 + resp_len;
            upstr->keepalive = completed;
        }

        return NGX_OK;
    }

    if (code == NGXMGR_SESSION_CONTINUE) {
        /* Full response is required for variable handling */
        if (buff_len < resp_len + 4) return NGX_AGAIN;

        /* Verify variable set, assign to context */
        cnt = ngx_http_session_validate_strlist(upstr->buffer.pos + 4,
                                                resp_len, NULL);
        if ((cnt <= 0) || ((cnt & 0x01) != 0)) {
            ngx_log_error(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                          "*** session manager: invalid manager varset");
            return NGX_HTTP_UPSTREAM_INVALID_HEADER;
        }

        /*
         * Note: there was a lot of experimentation with redirect, but it kept
         *       exploding because we are in upstream, not the primary handler.
         *       Eventually, realized that the accel-redirect mechanism was
         *       intended for things like php/lua, so hijacked that instead...
         */
        upstr->headers_in.x_accel_redirect =
                               ngx_list_push(&(upstr->headers_in.headers));
        if (upstr->headers_in.x_accel_redirect == NULL) return NGX_ERROR;
        upstr->headers_in.x_accel_redirect->hash = 1;
        ngx_str_set(&(upstr->headers_in.x_accel_redirect->key),
                    "X-Accel-Redirect");
        upstr->headers_in.x_accel_redirect->value =
                                ctx->slcf->valid_redirect_target;

        /* Push the context attribute information for variable lookup */
        attributes.data = upstr->buffer.pos + 4;
        attributes.len = resp_len;
        if (ngx_http_session_push_attributes(req, &attributes) != NGX_OK) {
            return NGX_ERROR;
        }

        /* Push the response/attribute contents into local cache if enabled */
        if ((ctx->slcf->localcache > 0) && (ctx->session_id.len != 0)) {
            ngx_http_session_cache_store(req, ctx->slcf, &(ctx->session_id),
                                         &attributes);
        }

        /* Complete the upstream, discard the remainder */
        upstr->headers_in.content_length_n = 0;
        upstr->headers_in.status_n = NGX_HTTP_OK;
        upstr->buffer.pos += 4 + resp_len;
        upstr->keepalive = completed;

        return NGX_OK;
    }

    if (code == NGXMGR_SESSION_ESTABLISH) {
        /* Full response is required for redirect and variable setting */
        if (buff_len < resp_len + 4) return NGX_AGAIN;

        /* Verify variable set, assign to context */
        cnt = ngx_http_session_validate_strlist(upstr->buffer.pos + 4,
                                                resp_len, &url_len);
        if ((cnt <= 0) || ((cnt & 0x01) != 1)) {
            ngx_log_error(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                          "*** session manager: invalid manager sess/varset");
            return NGX_HTTP_UPSTREAM_INVALID_HEADER;
        }

        /* Verify sid is the first entry (for below) and grab/verify length */
        id_len = 0;
        ptr = upstr->buffer.pos + url_len + 7;
        if ((ctx->slcf->cookie_name.len != 0) &&
                ((cnt < 3) || (ntohs(*((uint16_t *) ptr)) != 3) ||
                 (ngx_memcmp(ptr + 2, "sid", 3) != 0) ||
                 ((id_len = ntohs(*((uint16_t *) (ptr + 6)))) == 0) ||
                 (!ngx_http_session_valid_id(ptr + 8, id_len)))) {
            ngx_log_error(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                          "*** session manager: invalid manager session id");
            return NGX_HTTP_UPSTREAM_INVALID_HEADER;
        }

        /* Set up the redirect header (TODO - handle @ internal redirect?) */
        /* Or handle empty local configuration? */
        req->headers_out.location = ngx_list_push(&(req->headers_out.headers));
        if (req->headers_out.location == NULL) return NGX_ERROR;
        req->headers_out.location->hash = 1;
        ngx_str_set(&(req->headers_out.location->key), "Location");
        req->headers_out.location->value.len = url_len;
        req->headers_out.location->value.data = ngx_palloc(req->pool, url_len);
        if (req->headers_out.location->value.data == NULL) return NGX_ERROR;
        ngx_memcpy(req->headers_out.location->value.data,
                   upstr->buffer.pos + 6, url_len);

        /* Push the context attribute information for variable lookup */
        attributes.data = upstr->buffer.pos + url_len + 7;
        attributes.len = resp_len - url_len - 3;
        if (ngx_http_session_push_attributes(req, &attributes) != NGX_OK) {
            return NGX_ERROR;
        }

        /* Push the session cookie if defined (first attribute named sid) */
        if (ctx->slcf->cookie_name.len != 0) {
            sess_hdr = ngx_list_push(&(req->headers_out.headers));
            if (sess_hdr == NULL) return NGX_ERROR;
            sess_hdr->hash = 1;
            ngx_str_set(&(sess_hdr->key), "Set-Cookie");
            sess_hdr->value.len =
                   ctx->slcf->cookie_name.len + 1 + 
                   id_len + 8 + ctx->slcf->cookie_flags.len;
            sess_hdr->value.data = ngx_palloc(req->pool, sess_hdr->value.len);
            if (sess_hdr->value.data == NULL) return NGX_ERROR;
            ptr = sess_hdr->value.data;
            ngx_memcpy(ptr, ctx->slcf->cookie_name.data,
                       ctx->slcf->cookie_name.len);
            ptr += ctx->slcf->cookie_name.len;
            *(ptr++) = (u_char) '=';
            ngx_memcpy(ptr, attributes.data + 8, id_len);
            ptr += id_len;
            /* TODO - handle path and domain */
            ngx_memcpy(ptr, "; Path=/", 8);
            ptr += 8;
            if (ctx->slcf->cookie_flags.len != 0) {
                ngx_memcpy(ptr, ctx->slcf->cookie_flags.data,
                           ctx->slcf->cookie_flags.len);
                ptr += ctx->slcf->cookie_flags.len;
            }
        }

        /* Login is complete, discard the pending login cookie */
        if ((ctx->login_token.len != 0) &&
                (ctx->slcf->login_cookie_name.len != 0)) {
            if (ngx_http_session_req_cookie(req,
                                            &(ctx->slcf->login_cookie_name),
                                            NULL, 0) != NGX_OK) {
                return NGX_ERROR;
            }
        }

        /* Entire response is just a header set of redirect */
        upstr->headers_in.content_length_n = 0;
        upstr->headers_in.status_n = NGX_HTTP_MOVED_TEMPORARILY;
        upstr->state->status = NGX_HTTP_MOVED_TEMPORARILY;
        upstr->buffer.pos += 4 + resp_len;
        upstr->keepalive = completed;


        return NGX_OK;
    }

    if ((code == NGXMGR_EXTERNAL_REDIRECT) ||
            (code == NGXMGR_LOGIN_REDIRECT) ||
            (code == NGXMGR_SESSION_LOGOUT)) {
        /* Full response is required for redirect URL */
        if (buff_len < resp_len + 4) return NGX_AGAIN;

        /* Logout expires the session cookie and any (racing) cached entry */
        if (code == NGXMGR_SESSION_LOGOUT) {
            if ((ctx->slcf->cookie_name.len != 0) &&
                    (ngx_http_session_clear_cookie(req,
                                                   ctx->slcf) != NGX_OK)) {
                return NGX_ERROR;
            }
            if (ctx->session_id.len != 0) {
                ngx_http_session_cache_purge(req, &(ctx->session_id));
            }
        }

        /* Login redirect leads with the pending login token for the cookie */
        offset = 0;
        if (code == NGXMGR_LOGIN_REDIRECT) {
            ptr = upstr->buffer.pos + 4;
            if ((resp_len < 3) ||
                    ((tkn_len = ntohs(*((uint16_t *) ptr))) == 0) ||
                    ((uint32_t) (tkn_len + 3) > resp_len) ||
                    (ptr[tkn_len + 2] != '\0') ||
                    (!ngx_http_session_valid_id(ptr + 2, tkn_len))) {
                ngx_log_error(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                              "*** session manager: invalid login token");
                return NGX_HTTP_UPSTREAM_INVALID_HEADER;
            }
            offset = tkn_len + 3;

            /* Issue the pending login cookie, unless not configured */
            if (ctx->slcf->login_cookie_name.len != 0) {
                if (ngx_http_session_req_cookie(req,
                                                &(ctx->slcf->login_cookie_name),
                                                ptr + 2, tkn_len) != NGX_OK) {
                    return NGX_ERROR;
                }
            }
        }

        /* Push it to the location header */
        req->headers_out.location = ngx_list_push(&(req->headers_out.headers));
        if (req->headers_out.location == NULL) return NGX_ERROR;
        req->headers_out.location->hash = 1;
        ngx_str_set(&(req->headers_out.location->key), "Location");
        req->headers_out.location->value.len = resp_len - offset;
        req->headers_out.location->value.data = ngx_palloc(req->pool,
                                                           resp_len - offset);
        if (req->headers_out.location->value.data == NULL) return NGX_ERROR;
        ngx_memcpy(req->headers_out.location->value.data,
                   upstr->buffer.pos + 4 + offset, resp_len - offset);

        /* Entire response is just a header set of redirect */
        upstr->headers_in.content_length_n = 0;
        upstr->headers_in.status_n = NGX_HTTP_MOVED_TEMPORARILY;
        upstr->state->status = NGX_HTTP_MOVED_TEMPORARILY;
        upstr->buffer.pos += 4 + resp_len;
        upstr->keepalive = completed;

        return NGX_OK;
    }

    /* Errors and content only differ in their status code and content type */
    if (code == NGXMGR_CONTENT_RESPONSE) {
        if (buff_len < 6) return NGX_AGAIN;
        type_len = ntohs(*((uint16_t *) (upstr->buffer.pos + 4)));
        if (buff_len < (uint32_t) (type_len + 7)) return NGX_AGAIN;

        /* Content type is null terminated (terminator not in the length) */
        if ((resp_len < (uint32_t) (type_len + 3)) ||
                (*(upstr->buffer.pos + 6 + type_len) != '\0')) {
            ngx_log_error(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                          "*** session manager: unterminated content type");
            return NGX_HTTP_UPSTREAM_INVALID_HEADER;
        }

        /* Outbound content type comes from response */
        req->headers_out.content_type.len = type_len;
        req->headers_out.content_type.data = ngx_palloc(req->pool, type_len);
        if (req->headers_out.content_type.data == NULL) return NGX_ERROR;
        ngx_memcpy(req->headers_out.content_type.data,
                   upstr->buffer.pos + 6, type_len);
        req->headers_out.content_type_lowcase = NULL;

        /* Direct responses can contain transient identities, do not cache */
        sess_hdr = ngx_list_push(&(req->headers_out.headers));
        if (sess_hdr == NULL) return NGX_ERROR;
        sess_hdr->hash = 1;
        ngx_str_set(&(sess_hdr->key), "Cache-Control");
        ngx_str_set(&(sess_hdr->value), "no-store");

        /* Remainder is streamed from incoming response */
        upstr->headers_in.content_length_n = resp_len - 3 - type_len;
        upstr->headers_in.status_n = upstr->state->status = NGX_HTTP_OK;
        upstr->buffer.pos += 7 + type_len;
        upstr->keepalive = completed;

        return NGX_OK;
    }

    if (code == NGXMGR_ERROR_RESPONSE) {
        if (buff_len < 6) return NGX_AGAIN;

        /* Error page content is always HTML */
        req->headers_out.content_type_len = sizeof("text/html") - 1;
        ngx_str_set(&(req->headers_out.content_type), "text/html");
        req->headers_out.content_type_lowcase = NULL;

        /* Remainder is streamed from incoming response */
        upstr->headers_in.content_length_n = resp_len - 2;
        upstr->headers_in.status_n = upstr->state->status =
                               ntohs(*((uint16_t *) (upstr->buffer.pos + 4)));
        upstr->buffer.pos += 6;
        upstr->keepalive = completed;

        return NGX_OK;
    }

    if (code == NGXMGR_STATUS_CONTENT_RESPONSE) {
        if (buff_len < 8) return NGX_AGAIN;
        type_len = ntohs(*((uint16_t *) (upstr->buffer.pos + 6)));
        if (buff_len < (uint32_t) (type_len + 9)) return NGX_AGAIN;

        /* Content type is null terminated (terminator not in the length) */
        if ((resp_len < (uint32_t) (type_len + 5)) ||
                (*(upstr->buffer.pos + 8 + type_len) != '\0')) {
            ngx_log_error(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                          "*** session manager: unterminated content type");
            return NGX_HTTP_UPSTREAM_INVALID_HEADER;
        }

        /* Outbound content type comes from response */
        req->headers_out.content_type.len = type_len;
        req->headers_out.content_type.data = ngx_palloc(req->pool, type_len);
        if (req->headers_out.content_type.data == NULL) return NGX_ERROR;
        ngx_memcpy(req->headers_out.content_type.data,
                   upstr->buffer.pos + 8, type_len);
        req->headers_out.content_type_lowcase = NULL;

        /* API results (tokens) must never be cached */
        sess_hdr = ngx_list_push(&(req->headers_out.headers));
        if (sess_hdr == NULL) return NGX_ERROR;
        sess_hdr->hash = 1;
        ngx_str_set(&(sess_hdr->key), "Cache-Control");
        ngx_str_set(&(sess_hdr->value), "no-store");

        /* Remainder is streamed from incoming response */
        upstr->headers_in.content_length_n = resp_len - 5 - type_len;
        upstr->headers_in.status_n = upstr->state->status =
                               ntohs(*((uint16_t *) (upstr->buffer.pos + 4)));
        upstr->buffer.pos += 9 + type_len;
        upstr->keepalive = completed;

        return NGX_OK;
    }

    ngx_log_error(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                  "*** session manager: invalid manager response");
    return NGX_HTTP_UPSTREAM_INVALID_HEADER;
}

/**
 * Handle an abort of the underlying manager request.  Nothing to do here,
 * standard request cleanup will finish it from the module side.
 *
 * @param req The associated HTTP request instance (must have an underlying
 *            manager request context bound to it).
 */
static void ngx_http_session_abort_request(ngx_http_request_t *req) {
    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                   "*** session manager: abort request");
}

/**
 * Finalize the original request.  Since all of the handling of the response
 * was processed in the header callback, this is also empty.
 *
 * @param req The associated HTTP request instance (must have an underlying
 *            manager request context bound to it).
 * @param rc The final return status code for the request.
 */
static void ngx_http_session_finalize_request(ngx_http_request_t *req,
                                              ngx_int_t rc) {
    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                   "*** session manager: finalize request %d", rc);
}

/**
 * Turns out we need filter chains to properly handle the keepalive length
 * processing for the manager engine.
 */
static ngx_int_t ngx_http_session_filter_init(void *data) {
    ngx_http_session_request_ctx_t *ctx =
                      (ngx_http_session_request_ctx_t *) data;
    ngx_http_upstream_t *upstr = ctx->request->upstream;

    /*
     * Long story short.  Setting upstream length in process_header does not
     * work, because core NGINX handler resets length to -1 (read until upstream
     * closes).  So need to have an input filter to set the length, which
     * happens after header processing.
     */
    upstr->length = upstr->headers_in.content_length_n;

    /* Connection is only reusable once the filter has consumed the content */
    upstr->keepalive = (upstr->length == 0);

    return NGX_OK;
}

/* Note: this is essentially ngx_http_upstream_non_buffered_filter (static) */
static ngx_int_t ngx_http_session_filter(void *data, ssize_t bytes) {
    ngx_http_session_request_ctx_t *ctx =
                      (ngx_http_session_request_ctx_t *) data;
    ngx_http_upstream_t *upstr = ctx->request->upstream;
    ngx_chain_t *cl, **ll;
    ngx_buf_t *b;

    /* Handle incoming overrun for header-only request */
    if (upstr->length == 0) {
        ngx_log_error(NGX_LOG_WARN, ctx->request->connection->log, 0,
                      "Session manager sent more data than message length");
        upstr->keepalive = 0;
        return NGX_OK;
    }

    /* Allocate a free chain buffer onto the end of the upstream */
    ll = &(upstr->out_bufs); 
    for (cl = upstr->out_bufs; cl != NULL; cl = cl->next) {
        ll = &(cl->next);
    }
    cl = ngx_chain_get_free_buf(ctx->request->pool, &(upstr->free_bufs));
    if (cl == NULL) return NGX_ERROR;
    *ll = cl;

    /* Transfer the byte stream to the output buffer */
    b = &(upstr->buffer);
    cl->buf->pos = b->last;
    b->last += bytes;
    cl->buf->last = b->last;
    cl->buf->tag = upstr->output.tag;
    cl->buf->flush = 1;
    cl->buf->memory = 1;

    /* Likewise, error when content longer than indicated length */
    if (bytes > upstr->length) {
        ngx_log_error(NGX_LOG_WARN, ctx->request->connection->log, 0,
                      "Session manager sent more data than message length");
        cl->buf->last = cl->buf->pos + upstr->length;
        upstr->length = 0;
        upstr->keepalive = 0;
        return NGX_OK;
    }

    /* All this to get to this action... */
    upstr->length -= bytes;
    if (upstr->length == 0) upstr->keepalive = 1;

    return NGX_OK;
}

/**
 * Create a new upstream instance for issuing an underlying request to the
 * session manager.
 *
 * @param smcf The configuration object for the session location (for upstream
 *             data/configuration access).
 * @param req The associated HTTP request instance (must have an underlying
 *            manager request context bound to it).
 * @return Suitable NGX_* response code for the main engine.
 */
ngx_int_t ngx_http_session_create_upstream(ngx_http_session_loc_conf_t *smcf,
                                           ngx_http_request_t *req,
                                           ngx_http_session_request_ctx_t *ctx){
    ngx_http_upstream_t *upstr;
    ngx_int_t rc;

    ngx_log_debug(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                  "*** session manager: creating upstream request instance");

    /* Create the upstream data instance */
    if ((rc = ngx_http_upstream_create(req)) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    upstr = req->upstream;

    /* Pull the associated module/configuration details */
    upstr->output.tag = (ngx_buf_tag_t) &ngx_http_session_module;
    upstr->conf = &smcf->manager;

    /* Define all of the local message processing methods */
    upstr->create_request = ngx_http_session_create_request;
    upstr->reinit_request = ngx_http_session_reinit_request;
    upstr->process_header = ngx_http_session_process_header;
    upstr->abort_request = ngx_http_session_abort_request;
    upstr->finalize_request = ngx_http_session_finalize_request;

    /* Attach a no-op filter to properly set the upstream length */
    upstr->input_filter_init = ngx_http_session_filter_init;
    upstr->input_filter = ngx_http_session_filter;
    upstr->input_filter_ctx = ctx;

    /*
     * Notes from experimentation, if you discard the body, need to increment
     * req->main->count.  But if reading the body, don't do that or you end 
     * up in a loop of unfinished requests...
     */

    /* Collect any incoming POST data and process upstream */
    rc = ngx_http_read_client_request_body(req, ngx_http_upstream_init);
    if (rc >= NGX_HTTP_SPECIAL_RESPONSE) return rc;

    return NGX_DONE;
}
