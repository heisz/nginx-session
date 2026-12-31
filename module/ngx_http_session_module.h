/*
 * Definitions of the NGINX elements for the session management module.
 *
 * Copyright (C) 2018-2026 J.M. Heisz.  All Rights Reserved.
 * See the LICENSE file accompanying the distribution your rights to use
 * this software.
 */
#ifndef _NGX_HTTP_SESSION_MODULE

/* For coding consistency with other libraries */
#ifndef NGX_TRUE
#define NGX_TRUE 1
#endif
#ifndef NGX_FALSE
#define NGX_FALSE 0
#endif

/* Needed for reference in several locations */
extern ngx_module_t ngx_http_session_module;

/* Location configuration details for the module */
typedef struct {
    /* The upstream reference used for the connection to the manager */
    ngx_http_upstream_conf_t manager;

    /* The command byte for this location (driven by binding command) */
    ngx_int_t sess_req;

    /* Tags/flags for session instance determination and passing */
    ngx_str_t cookie_name;
    ngx_str_t parameter_name;
    ngx_uint_t oauth_mode;
    ngx_uint_t bearer_mode;
    ngx_str_t form_param_name;
    ngx_int_t form_param_enabled;

    /* Associated profile definition in the manager for session management */
    ngx_str_t profile_name;

    /* Target redirects for session-managed resource access */
    ngx_str_t valid_redirect_target;
    ngx_str_t invalid_redirect_target;

    /* Command/action for session control action instances */
    ngx_str_t action;

    /* Other session management options */
    ngx_str_t cookie_flags;

    /* Name of the pending login cookie, empty if not configured (unbound) */
    ngx_str_t login_cookie_name;

    /* Lifespan (seconds) of locally cached valid sessions, zero to disable */
    time_t localcache;
} ngx_http_session_loc_conf_t;

/* Main configuration, for form handling and local session cache options */
typedef struct {
    /* Internal option to globally enable rewrite handler for form input */
    ngx_uint_t form_param_needed;

    /* Local session cache is created only if a location enables it */
    ngx_uint_t localcache_needed;
    size_t localcache_size;
    ngx_shm_zone_t *localcache_zone;
} ngx_http_session_main_conf_t;

/* Associated context information for the upstream manager request handling */
typedef struct {
    /* The initial request that is being authenticated */
    ngx_http_request_t *request;

    /* For efficiency, the associated location configuration instance */
    ngx_http_session_loc_conf_t *slcf;

    /* The outbound manager request content */
    uint8_t *request_content;
    uint32_t request_length;

    /* The extracted session identifier, for local caching of the response */
    ngx_str_t session_id;

    /* Pending login token from the request (actions), cleared on establish */
    ngx_str_t login_token;
} ngx_http_session_request_ctx_t;

/* Exposed validator for session identifier/token character content */
ngx_int_t ngx_http_session_valid_id(u_char *ptr, uint16_t len);

/* Exposed method to create the upstream request instance */
ngx_int_t ngx_http_session_create_upstream(ngx_http_session_loc_conf_t *smcf,
                                           ngx_http_request_t *req,
                                           ngx_http_session_request_ctx_t *ctx);

/* Likewise, access method for any session attributes defined for the request */
ngx_str_t *ngx_http_get_session_attributes(ngx_http_request_t *req);

/* And the corresponding method to attach the session attributes to request */
ngx_int_t ngx_http_session_push_attributes(ngx_http_request_t *req,
                                           ngx_str_t *attrs);

/* Methods for the shared memory local cache of validated sessions */
ngx_int_t ngx_http_session_cache_init_zone(ngx_conf_t *cf,
                                           ngx_http_session_main_conf_t *smcf);
ngx_int_t ngx_http_session_cache_validate(ngx_http_request_t *req,
                                          ngx_http_session_loc_conf_t *slcf,
                                          ngx_str_t *session_id,
                                          ngx_str_t *attrs);
void ngx_http_session_cache_store(ngx_http_request_t *req,
                                  ngx_http_session_loc_conf_t *slcf,
                                  ngx_str_t *session_id, ngx_str_t *attrs);
void ngx_http_session_cache_purge(ngx_http_request_t *req,
                                  ngx_str_t *session_id);

#endif
