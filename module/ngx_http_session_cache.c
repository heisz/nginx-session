/*
 * Shared memory cache of validated sessions for the session module.
 *
 * Copyright (C) 2018-2027 J.M. Heisz.  All Rights Reserved.
 * See the LICENSE file accompanying the distribution your rights to use
 * this software.
 */
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include "ngx_http_session_module.h"

/**
 * Note on the caching model - it uses a shared memory block so that the
 * cache is available across all Nginx worker instances.  The cached session
 * data is variant due to the string/attributes, so on top of just expiring
 * cache records that have timed out a new large session record could push
 * out more than one older record.  The shared cache itself stores the
 * entries in a red/black binary tree (for lookup) along with an ordered
 * queue for determining the 'oldest' record.
 */

/* Maximum number of cache records to evict for room, to avoid overlocking */
#define NGX_HTTP_SESSCCH_MAX_EVICT 64

/* Number of expired entries to attempt to reclaim on each session store */
#define NGX_HTTP_SESSCCH_EXPIRE_CNT 2

/* Largest entry (fraction of the zone) to cache, so one can't dominate */
#define NGX_HTTP_SESSCCH_MAX_ENTRY_FRAC 8

/* Variant storage structure for the cached session, keyed by sid */
typedef struct {
    ngx_str_node_t sid;
    ngx_queue_t queue;
    time_t expire;

    /* Time the session was cached, for handling shorter location timeouts */
    time_t stored;

    /* Configuration generation that cached the session (reload discards) */
    ngx_uint_t generation;

    /* Manager (upstream) instance that validated the session */
    ngx_str_t manager;
    in_port_t manager_port;

    /* Original session details, inbound and outbound */
    ngx_str_t profile;
    ngx_str_t addr;
    ngx_str_t attrs;

    /* Variant data trailer, all contained strings point into here */
    u_char data[1];
} ngx_http_session_cache_node_t;

/* The tracking elements allocated in the shared memory zone */
typedef struct {
    ngx_rbtree_t rbtree;
    ngx_rbtree_node_t sentinel;
    ngx_queue_t queue;

    /* Current configuration generation, incremented by each reload */
    ngx_uint_t generation;
} ngx_http_session_cache_shctx_t;

/* Individual worker/process context reference to the shared elements */
typedef struct {
    ngx_http_session_cache_shctx_t *sh;
    ngx_slab_pool_t *shpool;

    /* Configuration generation of this (cycle) instance for entry matching */
    ngx_uint_t generation;

    /* Size limit for an individual cache entry, based on the zone size */
    size_t max_entry;
} ngx_http_session_cache_ctx_t;

/* Initialization callback for the shared zone */
static ngx_int_t ngx_http_session_cache_zone_init(ngx_shm_zone_t *shm_zone,
                                                  void *data) {
    ngx_http_session_cache_ctx_t *ctx = shm_zone->data;
    ngx_http_session_cache_ctx_t *octx = data;
    size_t len;

    ctx->max_entry = shm_zone->shm.size / NGX_HTTP_SESSCCH_MAX_ENTRY_FRAC;

    /* For reload, just init with the original references (but increment gen) */
    if (octx != NULL) {
        ctx->sh = octx->sh;
        ctx->shpool = octx->shpool;
        ctx->generation = ++(ctx->sh->generation);
        return NGX_OK;
    }

    ctx->shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;
    if (shm_zone->shm.exists) {
        ctx->sh = ctx->shpool->data;
        ctx->generation = ctx->sh->generation;
        return NGX_OK;
    }

    /* New zone, allocate and initialize the storage and tracking structures */
    ctx->sh = ngx_slab_alloc(ctx->shpool,
                             sizeof(ngx_http_session_cache_shctx_t));
    if (ctx->sh == NULL) return NGX_ERROR;
    ctx->shpool->data = ctx->sh;

    ngx_rbtree_init(&(ctx->sh->rbtree), &(ctx->sh->sentinel),
                    ngx_str_rbtree_insert_value);
    ngx_queue_init(&(ctx->sh->queue));
    ctx->sh->generation = 0;
    ctx->generation = 0;

    /* Provide a context message fragment for slab messaging */
    len = sizeof(" in session cache zone \"\"") + shm_zone->shm.name.len;
    ctx->shpool->log_ctx = ngx_slab_alloc(ctx->shpool, len);
    if (ctx->shpool->log_ctx == NULL) return NGX_ERROR;
    ngx_sprintf(ctx->shpool->log_ctx, " in session cache zone \"%V\"%Z",
                &(shm_zone->shm.name));

    /* A full cache is expected (oldest are evicted), don't log alloc failure */
    ctx->shpool->log_nomem = 0;

    return NGX_OK;
}

/* Common method to unlink and release a cache entry (under lock) */
static void ngx_http_session_cache_delete(ngx_http_session_cache_ctx_t *ctx,
                                          ngx_http_session_cache_node_t *nd) {
    ngx_queue_remove(&(nd->queue));
    ngx_rbtree_delete(&(ctx->sh->rbtree), &(nd->sid.node));
    ngx_slab_free_locked(ctx->shpool, nd);
}

/* Retrieve the cache entry for the given session id (under lock) */
static ngx_http_session_cache_node_t
               *ngx_http_session_cache_find(ngx_http_session_cache_ctx_t *ctx,
                                            ngx_str_t *session_id) {
    ngx_str_node_t *sid;

    /* Locate the structure sid entry from the red/black tree */
    sid = ngx_str_rbtree_lookup(&(ctx->sh->rbtree), session_id,
                                ngx_crc32_short(session_id->data,
                                                session_id->len));
    if (sid == NULL) return NULL;

    /* Back-adjust from the sid to the structure start */
    return (ngx_http_session_cache_node_t *)
               ((u_char *) sid - offsetof(ngx_http_session_cache_node_t, sid));
}

/* Retrieve the cache context instance, if caching has been configured */
static ngx_http_session_cache_ctx_t
               *ngx_http_session_cache_ctx(ngx_http_request_t *req) {
    ngx_http_session_main_conf_t *smcf;

    smcf = ngx_http_get_module_main_conf(req, ngx_http_session_module);
    if ((smcf == NULL) || (smcf->localcache_zone == NULL)) return NULL;

    return (ngx_http_session_cache_ctx_t *) smcf->localcache_zone->data;
}

/**
 * Create the shared memory zone for the local session cache, called in module
 * init based on local cache enablement.
 *
 * @param cf The main configuration object, for allocation.
 * @param smcf The module main configuration, to bind the zone to.
 * @return NGX_OK on success, NGX_ERROR on allocation failure.
 */
ngx_int_t ngx_http_session_cache_init_zone(ngx_conf_t *cf,
                                           ngx_http_session_main_conf_t *smcf) {
    static ngx_str_t zone_name = ngx_string("ngx_http_session_cache");
    ngx_http_session_cache_ctx_t *ctx;
    ngx_shm_zone_t *zone;

    ctx = ngx_pcalloc(cf->pool, sizeof(ngx_http_session_cache_ctx_t));
    if (ctx == NULL) return NGX_ERROR;

    zone = ngx_shared_memory_add(cf, &zone_name, smcf->localcache_size,
                                 &ngx_http_session_module);
    if (zone == NULL) return NGX_ERROR;

    zone->init = ngx_http_session_cache_zone_init;
    zone->data = ctx;
    smcf->localcache_zone = zone;

    return NGX_OK;
}

/**
 * Validate the provided session id against the cache.
 *
 * @param req The associated HTTP request instance.
 * @param slcf The location configuration (manager, profile and lifespan).
 * @param session_id The session identifier extracted from the request.
 * @param attrs Returned copy (request pool) of the cached session attributes.
 * @return NGX_OK if a valid session was found, NGX_DECLINED if not found or
 *         NGX_ERROR on allocation failure.
 */
ngx_int_t ngx_http_session_cache_validate(ngx_http_request_t *req,
                                          ngx_http_session_loc_conf_t *slcf,
                                          ngx_str_t *session_id,
                                          ngx_str_t *attrs) {
    ngx_http_session_cache_ctx_t *ctx = ngx_http_session_cache_ctx(req);
    ngx_str_t *addr = &(req->connection->addr_text);
    ngx_http_upstream_srv_conf_t *uscf = slcf->manager.upstream;
    ngx_http_session_cache_node_t *nd;

    /* Ony applicable if caching is enabled in this location */
    if (ctx == NULL) return NGX_DECLINED;

    /* Pull the cache entry by id, answer is simple if not there */
    ngx_shmtx_lock(&(ctx->shpool->mutex));
    nd = ngx_http_session_cache_find(ctx, session_id);
    if (nd == NULL) {
        ngx_shmtx_unlock(&(ctx->shpool->mutex));
        return NGX_DECLINED;
    }

    /* Check for timeout or config reload, delete and decline if either */
    if ((ngx_time() >= nd->expire) || (nd->generation != ctx->generation)) {
        ngx_http_session_cache_delete(ctx, nd);
        ngx_shmtx_unlock(&(ctx->shpool->mutex));
        return NGX_DECLINED;
    }

    /* Specifics of current location might make a shorter timeout */
    if (ngx_time() >= nd->stored + slcf->localcache) {
        ngx_shmtx_unlock(&(ctx->shpool->mutex));
        return NGX_DECLINED;
    }

    /* Change in manager, profile/context or origin address, full revalidate */
    if ((nd->manager.len != uscf->host.len) ||
            (ngx_memcmp(nd->manager.data, uscf->host.data,
                        nd->manager.len) != 0) ||
            (nd->manager_port != uscf->port) ||
            (nd->profile.len != slcf->profile_name.len) ||
            (ngx_memcmp(nd->profile.data, slcf->profile_name.data,
                        nd->profile.len) != 0) ||
            (nd->addr.len != addr->len) ||
            (ngx_memcmp(nd->addr.data, addr->data, addr->len) != 0)) {
        ngx_shmtx_unlock(&(ctx->shpool->mutex));
        return NGX_DECLINED;
    }

    /* Valid, copy attributes if requested (can't use share unlocked) */
    attrs->len = nd->attrs.len;
    attrs->data = ngx_pnalloc(req->pool, nd->attrs.len + 1);
    if (attrs->data == NULL) {
        ngx_shmtx_unlock(&(ctx->shpool->mutex));
        return NGX_ERROR;
    }
    ngx_memcpy(attrs->data, nd->attrs.data, nd->attrs.len);

    /* Usage shuffles session to the head of the aging queue */
    ngx_queue_remove(&(nd->queue));
    ngx_queue_insert_head(&(ctx->sh->queue), &(nd->queue));
    ngx_shmtx_unlock(&(ctx->shpool->mutex));

    return NGX_OK;
}

/**
 * Store a validated session (and attributes) into the local cache.  No return,
 * any failure just forces session to be revalidated next time.
 *
 * @param req The associated HTTP request instance.
 * @param slcf The location configuration (manager, profile and lifespan).
 * @param session_id The session identifier that was validated.
 * @param attrs The session attribute set returned by the manager.
 */
void ngx_http_session_cache_store(ngx_http_request_t *req,
                                  ngx_http_session_loc_conf_t *slcf,
                                  ngx_str_t *session_id, ngx_str_t *attrs) {
    ngx_http_session_cache_ctx_t *ctx = ngx_http_session_cache_ctx(req);
    ngx_str_t *addr = &(req->connection->addr_text);
    ngx_http_upstream_srv_conf_t *uscf = slcf->manager.upstream;
    ngx_http_session_cache_node_t *nd;
    ngx_queue_t *q;
    ngx_int_t idx;
    size_t len;
    u_char *ptr;

    if (ctx == NULL) return;

    /* Data instance uses extensible string embedding */
    len = offsetof(ngx_http_session_cache_node_t, data) + session_id->len +
              uscf->host.len + slcf->profile_name.len + addr->len + attrs->len;

    ngx_shmtx_lock(&(ctx->shpool->mutex));

    /* If prior entry exists, discard it for replacement */
    nd = ngx_http_session_cache_find(ctx, session_id);
    if (nd != NULL) ngx_http_session_cache_delete(ctx, nd);

    /* Too large an entry would flush many others, just leave it uncached */
    if (len > ctx->max_entry) {
        ngx_shmtx_unlock(&(ctx->shpool->mutex));
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                       "*** session manager: session too large to cache: %uz",
                       len);
        return;
    }

    /* Scan back of queue for potentially expired/stale sessions (discard) */
    for (idx = 0; idx < NGX_HTTP_SESSCCH_EXPIRE_CNT; idx++) {
        if (ngx_queue_empty(&(ctx->sh->queue))) break;
        q = ngx_queue_last(&(ctx->sh->queue));
        nd = ngx_queue_data(q, ngx_http_session_cache_node_t, queue);
        if ((ngx_time() < nd->expire) &&
                (nd->generation == ctx->generation)) break;
        ngx_http_session_cache_delete(ctx, nd);
    }

    /* Allocate slab entry, discarding oldest cache records if full */
    nd = ngx_slab_alloc_locked(ctx->shpool, len);
    for (idx = 0; (nd == NULL) && (idx < NGX_HTTP_SESSCCH_MAX_EVICT); idx++) {
        if (ngx_queue_empty(&(ctx->sh->queue))) break;
        q = ngx_queue_last(&(ctx->sh->queue));
        ngx_http_session_cache_delete(ctx,
                    ngx_queue_data(q, ngx_http_session_cache_node_t, queue));
        nd = ngx_slab_alloc_locked(ctx->shpool, len);
    }
    if (nd == NULL) {
        /* Overflow, unable to store session entry into cache */
        ngx_shmtx_unlock(&(ctx->shpool->mutex));
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                       "*** session manager: unable to cache session");
        return;
    }

    /* Set up string references into structure data region */
    ptr = nd->data;
    nd->sid.str.len = session_id->len;
    nd->sid.str.data = ptr;
    ptr = ngx_cpymem(ptr, session_id->data, session_id->len);
    nd->manager.len = uscf->host.len;
    nd->manager.data = ptr;
    ptr = ngx_cpymem(ptr, uscf->host.data, uscf->host.len);
    nd->manager_port = uscf->port;
    nd->profile.len = slcf->profile_name.len;
    nd->profile.data = ptr;
    ptr = ngx_cpymem(ptr, slcf->profile_name.data, slcf->profile_name.len);
    nd->addr.len = addr->len;
    nd->addr.data = ptr;
    ptr = ngx_cpymem(ptr, addr->data, addr->len);
    nd->attrs.len = attrs->len;
    nd->attrs.data = ptr;
    ngx_memcpy(ptr, attrs->data, attrs->len);
    nd->stored = ngx_time();
    nd->expire = nd->stored + slcf->localcache;
    nd->generation = ctx->generation;

    /* Push the instance (id) into the cache lookup tree */
    nd->sid.node.key = ngx_crc32_short(session_id->data, session_id->len);
    ngx_rbtree_insert(&(ctx->sh->rbtree), &(nd->sid.node));
    ngx_queue_insert_head(&(ctx->sh->queue), &(nd->queue));

    ngx_shmtx_unlock(&(ctx->shpool->mutex));

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                   "*** session manager: cached session for %d s",
                   (int) slcf->localcache);
}

/**
 * Exposed method to purge a cached session (for use with session actions
 * like logout).
 *
 * @param req The associated HTTP request instance.
 * @param session_id The session identifier to purge from the cache.
 */
void ngx_http_session_cache_purge(ngx_http_request_t *req,
                                  ngx_str_t *session_id) {
    ngx_http_session_cache_ctx_t *ctx = ngx_http_session_cache_ctx(req);
    ngx_http_session_cache_node_t *nd;

    if (ctx == NULL) return;

    ngx_shmtx_lock(&(ctx->shpool->mutex));
    nd = ngx_http_session_cache_find(ctx, session_id);
    if (nd != NULL) ngx_http_session_cache_delete(ctx, nd);
    ngx_shmtx_unlock(&(ctx->shpool->mutex));

    /* Would log the id but we've deleted it */
    if (nd != NULL) {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, req->connection->log, 0,
                       "*** session manager: purged cached session");
    }
}
