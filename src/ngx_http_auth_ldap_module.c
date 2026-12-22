/*
 * Copyright (C) 2011-2013 Valery Komarov <komarov@valerka.net>
 * Copyright (C) 2013 Jiri Hruska <jirka@fud.cz>
 * Copyright (C) 2015-2016 Victor Hahn Castell <victor.hahn@flexoptix.net>
 * Copyright (c) 2026, Jochen Neumeister <joneum@FreeBSD.org>
 *
 * BSD 2-Clause, see LICENSE.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <ngx_md5.h>
#include <ldap.h>
#include <openssl/opensslv.h>

// used for manual warnings
#define XSTR(x) STR(x)
#define STR(x) #x
// make sure manual warnings don't get escalated to errors
#ifdef __clang__
#pragma clang diagnostic warning "-W#warnings"
#else
#ifdef __GNUC__
#if GNUC > 4
#pragma GCC diagnostic warning "-Wcpp"
#endif
#endif
#endif
// TODO: do the same stuff for MSVC and/or other compilers


#ifndef LDAP_PROTO_EXT
/* Some OpenLDAP headers are accidentally missing ldap_init_fd() etc. */

#define LDAP_PROTO_TCP 1 /* ldap://  */
#define LDAP_PROTO_UDP 2 /* reserved */
#define LDAP_PROTO_IPC 3 /* ldapi:// */
#define LDAP_PROTO_EXT 4 /* user-defined socket/sockbuf */

extern int ldap_init_fd(ber_socket_t fd, int proto, const char *url, LDAP **ld);
#endif

#define OUTCOME_ERROR          -1 /* Some error occurred in the process */
#define OUTCOME_DENY            0
#define OUTCOME_ALLOW           1
#define OUTCOME_CACHED_DENY     2 /* Cached results */
#define OUTCOME_CACHED_ALLOW    3
#define OUTCOME_UNCERTAIN       4 /* Not yet decided */

#define NGX_HTTP_AUTH_LDAP_MAX_SERVERS_SIZE 7

/* what ssl_check_cert asks for */
#define NGX_HTTP_AUTH_LDAP_CERT_OFF    0
#define NGX_HTTP_AUTH_LDAP_CERT_CHAIN  1
#define NGX_HTTP_AUTH_LDAP_CERT_FULL   2


/*
 * One require group rule, and how many commas its template carries.  The
 * value is a DN, and the part of it behind the first relative name is the
 * base the group is searched under, so a variable that brings a comma of
 * its own picks that base.  -1 where there is no variable and nothing to
 * hold the value against.
 */
typedef struct {
    ngx_http_complex_value_t value;
    ngx_int_t commas;
    ngx_flag_t commas_min;
} ngx_http_auth_ldap_group_rule_t;

typedef struct {
    LDAPURLDesc *ludpp;
    ngx_str_t url;
    ngx_url_t parsed_url;
    ngx_str_t alias;

    ngx_str_t bind_dn;
    ngx_str_t bind_dn_passwd;

    ngx_str_t group_attribute;
    ngx_flag_t group_attribute_dn;

    /*
     * A search filter of one's own, in which the token "$remote_user" stands
     * for the login, escaped for a filter.  It replaces the filter the url
     * builds from a single attribute, so a login may be found by any of
     * several attributes.  Empty when the url's attribute is used.
     */
    ngx_str_t user_filter;

    /*
     * The attributes of the user entry to read in the search and to hand on
     * through $ldap_attr_<name>, alongside $ldap_user_dn.  NULL when none are
     * asked for and the search reads no attributes at all.
     */
    ngx_array_t *user_attributes;   /* of ngx_str_t */

    ngx_uint_t ssl_check_cert;
    ngx_str_t ssl_ca_dir;
    ngx_str_t ssl_ca_file;
    ngx_str_t ssl_crl_file;

    ngx_array_t *require_group;     /* of ngx_http_auth_ldap_group_rule_t */
    ngx_array_t *require_user;      /* array of ngx_http_complex_value_t */
    ngx_flag_t require_valid_user;
    ngx_http_complex_value_t require_valid_user_dn;
    ngx_flag_t satisfy_all;
    ngx_flag_t referral;

    ngx_uint_t connections;
    ngx_uint_t max_down_retries;
    ngx_msec_t connect_timeout;
    ngx_msec_t reconnect_timeout;
    ngx_msec_t bind_timeout;
    ngx_msec_t request_timeout;
    ngx_queue_t free_connections;
    ngx_queue_t waiting_requests;

    /*
     * Whether an outcome for this server may be cached at all.  The cache
     * key is the user, the password and the bytes of this struct, so a
     * require rule that is a variable is not in it: the same credentials
     * would hit an entry that was made while the rule asked for something
     * else.  Servers with such a rule are therefore not cached.
     */
    ngx_flag_t cacheable;

#if (NGX_OPENSSL)
    /*
     * The authorities this server is held against, in a store of its own.
     * The SSL context belongs to the configuration and is shared by every
     * server in it, so authorities loaded into its store would be trusted by
     * all the others as well -- and a server that names none would put the
     * store of the system back behind the ones that were named.  The store
     * is built in init_main_conf and attached to each connection.
     */
    X509_STORE *ssl_store;
#endif

    /*
     * How many commas the template of require_valid_user_dn carries, or -1
     * when it carries no variable.  The value becomes a bind DN, and a
     * variable that brings a comma of its own adds a relative name: a login
     * of "svc,ou=admins,dc=x" would bind somewhere else entirely.
     */
    ngx_int_t valid_user_dn_commas;
    ngx_flag_t valid_user_dn_commas_min;

    /*
     * The connections this worker made, in the order it made them, so that
     * they can all be closed when it leaves.  Deliberately behind
     * free_connections: the server hash covers the struct only up to that
     * field, and a field in front of it would change which servers count as
     * the same one.
     */
    ngx_array_t *conns;         /* of ngx_http_auth_ldap_connection_t * */

    /*
     * Whether the url names a host rather than an address, and what to ask.
     * A name is asked again for every connection that is made, so an answer
     * that changed is taken up without a reload; the addresses the
     * configuration resolved are what is left when nothing is configured to
     * ask with.
     */
    ngx_flag_t resolve;
    ngx_resolver_t *resolver;
    ngx_msec_t resolver_timeout;

    /*
     * Set where the host could not be resolved while the configuration was
     * read.  That is an error without a resolver and none with one: the name
     * is asked when a connection is made, which is the whole point of
     * having one.  init_main_conf decides, because the resolver may be
     * configured after this block.
     */
    ngx_flag_t unresolved;
} ngx_http_auth_ldap_server_t;

typedef struct {
    ngx_array_t *servers;        /* array of ngx_http_auth_ldap_server_t */
    ngx_flag_t cache_enabled;
    ngx_msec_t cache_expiration_time;
    size_t cache_size;
    ngx_int_t servers_size;
    ngx_resolver_t *resolver;
    ngx_msec_t resolver_timeout;
#if (NGX_OPENSSL)
    ngx_ssl_t ssl;
#endif
} ngx_http_auth_ldap_main_conf_t;

typedef struct {
    ngx_http_complex_value_t *realm;
    ngx_array_t *servers;       /* array of ngx_http_auth_ldap_server_t* */
} ngx_http_auth_ldap_loc_conf_t;

/* one attribute of the user entry, as $ldap_attr_<name> gives it back */
typedef struct {
    ngx_str_t name;
    ngx_str_t value;
} ngx_http_auth_ldap_attr_t;

typedef struct {
    uint32_t small_hash;     /* murmur2 hash of username ^ &server       */
    uint32_t outcome;        /* OUTCOME_DENY or OUTCOME_ALLOW            */
    ngx_msec_t time;         /* ngx_current_msec when created            */
    u_char big_hash[16];     /* md5 hash of (username, server, password) */
} ngx_http_auth_ldap_cache_elt_t;

typedef struct {
    ngx_http_auth_ldap_cache_elt_t *buckets;
    ngx_uint_t num_buckets;
    ngx_uint_t elts_per_bucket;
    ngx_msec_t expiration_time;
} ngx_http_auth_ldap_cache_t;

/*
 * The key of an entry, which belongs to one server.  It sits beside the
 * lookup rather than in the request: the cache is read for every server of
 * the location, and a key one of them left behind would be the key an
 * outcome of another server is written under.  A bucket of NULL is a key
 * that was never made, and nothing may be written with it.
 */
typedef struct {
    ngx_http_auth_ldap_cache_elt_t *bucket;
    u_char big_hash[16];
    uint32_t small_hash;
} ngx_http_auth_ldap_cache_key_t;

typedef enum {
    PHASE_START,
    PHASE_SEARCH,
    PHASE_CHECK_USER,
    PHASE_CHECK_GROUP,
    PHASE_CHECK_BIND,
    PHASE_REBIND,
    PHASE_NEXT
} ngx_http_auth_ldap_request_phase_t;

typedef struct {
    ngx_http_request_t *r;
    ngx_uint_t server_index;
    ngx_http_auth_ldap_server_t *server;
    ngx_http_auth_ldap_request_phase_t phase;
    unsigned int iteration;
    int outcome;

    struct ngx_http_auth_ldap_connection *c;
    ngx_queue_t queue;
    ngx_event_t timer;
    int replied;
    int error_code;
    ngx_str_t error_msg;
    ngx_str_t dn;
    ngx_str_t user_dn;
    ngx_str_t group_dn;

    /* the WWW-Authenticate value for this request, evaluated once */
    ngx_str_t realm;

    /*
     * The attributes the search read from the user entry, for
     * $ldap_attr_<name>.  Allocated in the request pool when the server asks
     * for any; NULL otherwise.
     */
    ngx_array_t *attrs;         /* of ngx_http_auth_ldap_attr_t */

    ngx_http_auth_ldap_cache_key_t cache_key;
} ngx_http_auth_ldap_ctx_t;

typedef enum {
    STATE_DISCONNECTED,
    STATE_RESOLVING,
    STATE_INITIAL_BINDING,
    STATE_CONNECTING,
    STATE_READY,
    STATE_BINDING,
    STATE_SEARCHING,
    STATE_COMPARING
} ngx_http_auth_ldap_connection_state_t;

typedef struct ngx_http_auth_ldap_connection {
    ngx_log_t *log;
    ngx_http_auth_ldap_server_t *server;
    ngx_peer_connection_t conn;
    ngx_event_t reconnect_event;

#if (NGX_OPENSSL)
    ngx_pool_t *pool;
    ngx_ssl_t *ssl;
#endif

    ngx_queue_t queue;
    ngx_http_auth_ldap_ctx_t *rctx;

    LDAP* ld;
    ngx_http_auth_ldap_connection_state_t state;
    int msgid;

    /*
     * How often this connection has been rebuilt at once after the
     * directory dropped it.  Per connection and not per server: with more
     * than one connection they counted into the same number, and one that
     * came back reset it for all the others.
     */
    ngx_uint_t down_retries;

    /* the address a name was resolved to, for this attempt only */
    ngx_addr_t resolved_addr;
    ngx_sockaddr_t resolved_sockaddr;
    u_char resolved_name[NGX_SOCKADDR_STRLEN];
    unsigned resolved:1;

    /*
     * Closing runs through libldap: ldap_unbind_ext() calls the sockbuf's
     * close, which closes the connection again.  One pass is enough.
     */
    unsigned closing:1;

    /*
     * Set from the moment the bind of a user is sent until the bind back to
     * the bind DN has answered.  In between the connection is bound as the
     * user, or about to be, and the next request must not search over it.
     */
    unsigned bound_as_user:1;
} ngx_http_auth_ldap_connection_t;

static char * ngx_http_auth_ldap_ldap_server_block(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char * ngx_http_auth_ldap_ldap_server(ngx_conf_t *cf, ngx_command_t *dummy, void *conf);
static char * ngx_http_auth_ldap(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char * ngx_http_auth_ldap_servers(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char * ngx_http_auth_ldap_parse_url(ngx_conf_t *cf, ngx_http_auth_ldap_server_t *server);
static char * ngx_http_auth_ldap_resolver(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char * ngx_http_auth_ldap_parse_require(ngx_conf_t *cf, ngx_http_auth_ldap_server_t *server);
static ngx_uint_t ngx_http_auth_ldap_count_commas(ngx_str_t *s);
static ngx_flag_t ngx_http_auth_ldap_ends_in_variable(ngx_str_t *s);
static char * ngx_http_auth_ldap_parse_satisfy(ngx_conf_t *cf, ngx_http_auth_ldap_server_t *server);
static char * ngx_http_auth_ldap_parse_referral(ngx_conf_t *cf, ngx_http_auth_ldap_server_t *server);
static void ngx_http_auth_ldap_free_urldesc(void *data);
static ngx_int_t ngx_http_auth_ldap_escape_filter(ngx_http_request_t *r,
    ngx_str_t *in, ngx_str_t *out);
static char * ngx_http_auth_ldap_read_secret_file(ngx_conf_t *cf,
    ngx_str_t *name, ngx_str_t *out);
static ngx_str_t ngx_http_auth_ldap_log_safe(ngx_http_request_t *r,
    ngx_str_t *in);
static u_char * ngx_http_auth_ldap_expand_user_filter(ngx_http_request_t *r,
    ngx_str_t *tmpl, ngx_str_t *user);
static ngx_int_t ngx_http_auth_ldap_variable_user_dn(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_auth_ldap_variable_attr(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static void * ngx_http_auth_ldap_create_main_conf(ngx_conf_t *cf);
static char * ngx_http_auth_ldap_init_main_conf(ngx_conf_t *cf, void *parent);
static void * ngx_http_auth_ldap_create_loc_conf(ngx_conf_t *);
static char * ngx_http_auth_ldap_merge_loc_conf(ngx_conf_t *, void *, void *);
static ngx_int_t ngx_http_auth_ldap_init_worker(ngx_cycle_t *cycle);
static void ngx_http_auth_ldap_exit_worker(ngx_cycle_t *cycle);
static ngx_int_t ngx_http_auth_ldap_init(ngx_conf_t *cf);
static ngx_int_t ngx_http_auth_ldap_init_cache(ngx_cycle_t *cycle);
static void ngx_http_auth_ldap_schedule_reconnect(ngx_http_auth_ldap_connection_t *c,
    ngx_msec_t delay);
static void ngx_http_auth_ldap_close_connection(ngx_http_auth_ldap_connection_t *c);
static void ngx_http_auth_ldap_request_timer_handler(ngx_event_t *ev);
static void ngx_http_auth_ldap_request_cleanup(void *data);
static void ngx_http_auth_ldap_connect(ngx_http_auth_ldap_connection_t *c);
static void ngx_http_auth_ldap_read_handler(ngx_event_t *rev);
static void ngx_http_auth_ldap_reconnect_handler(ngx_event_t *);
static ngx_int_t ngx_http_auth_ldap_init_connections(ngx_cycle_t *cycle);
static ngx_int_t ngx_http_auth_ldap_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_auth_ldap_authenticate(ngx_http_request_t *r, ngx_http_auth_ldap_ctx_t *ctx,
        ngx_http_auth_ldap_loc_conf_t *conf);
static ngx_int_t ngx_http_auth_ldap_search(ngx_http_request_t *r, ngx_http_auth_ldap_ctx_t *ctx);
static ngx_int_t ngx_http_auth_ldap_check_user(ngx_http_request_t *r, ngx_http_auth_ldap_ctx_t *ctx);
static ngx_int_t ngx_http_auth_ldap_build_bind_dn(ngx_http_request_t *r,
    ngx_http_auth_ldap_ctx_t *ctx, ngx_str_t *dn);
static ngx_int_t ngx_http_auth_ldap_check_group(ngx_http_request_t *r, ngx_http_auth_ldap_ctx_t *ctx);
static ngx_int_t ngx_http_auth_ldap_check_bind(ngx_http_request_t *r, ngx_http_auth_ldap_ctx_t *ctx);
static ngx_int_t ngx_http_auth_ldap_recover_bind(ngx_http_request_t *r, ngx_http_auth_ldap_ctx_t *ctx);
#if (NGX_OPENSSL)
static ngx_int_t ngx_http_auth_ldap_restore_handlers(ngx_connection_t *conn);
#endif

ngx_http_auth_ldap_cache_t ngx_http_auth_ldap_cache;

static ngx_command_t ngx_http_auth_ldap_commands[] = {
    {
        ngx_string("ldap_server"),
        NGX_HTTP_MAIN_CONF | NGX_CONF_BLOCK | NGX_CONF_TAKE1,
        ngx_http_auth_ldap_ldap_server_block,
        NGX_HTTP_MAIN_CONF_OFFSET,
        0,
        NULL
    },
    {
        ngx_string("auth_ldap_cache_enabled"),
        NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
        ngx_conf_set_flag_slot,
        NGX_HTTP_MAIN_CONF_OFFSET,
        offsetof(ngx_http_auth_ldap_main_conf_t, cache_enabled),
        NULL
    },
    {
        ngx_string("auth_ldap_cache_expiration_time"),
        NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
        ngx_conf_set_msec_slot,
        NGX_HTTP_MAIN_CONF_OFFSET,
        offsetof(ngx_http_auth_ldap_main_conf_t, cache_expiration_time),
        NULL
    },
    {
        ngx_string("auth_ldap_cache_size"),
        NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
        ngx_conf_set_size_slot,
        NGX_HTTP_MAIN_CONF_OFFSET,
        offsetof(ngx_http_auth_ldap_main_conf_t, cache_size),
        NULL
    },
    {
        ngx_string("auth_ldap_resolver"),
        NGX_HTTP_MAIN_CONF | NGX_CONF_1MORE,
        ngx_http_auth_ldap_resolver,
        NGX_HTTP_MAIN_CONF_OFFSET,
        0,
        NULL
    },
    {
        ngx_string("auth_ldap_resolver_timeout"),
        NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
        ngx_conf_set_msec_slot,
        NGX_HTTP_MAIN_CONF_OFFSET,
        offsetof(ngx_http_auth_ldap_main_conf_t, resolver_timeout),
        NULL
    },
    {
        ngx_string("auth_ldap_servers_size"),
        NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
        ngx_conf_set_num_slot,
        NGX_HTTP_MAIN_CONF_OFFSET,
        offsetof(ngx_http_auth_ldap_main_conf_t, servers_size),
        NULL
    },
    {
        ngx_string("auth_ldap"),
        NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LMT_CONF | NGX_CONF_TAKE1,
        ngx_http_auth_ldap,
        NGX_HTTP_LOC_CONF_OFFSET,
        0,
        NULL
    },
    {
        ngx_string("auth_ldap_servers"),
        NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LMT_CONF | NGX_CONF_ANY,
        ngx_http_auth_ldap_servers,
        NGX_HTTP_LOC_CONF_OFFSET,
        0,
        NULL
    },
    ngx_null_command
};

static ngx_http_module_t ngx_http_auth_ldap_module_ctx = {
    NULL,                                /* preconfiguration */
    ngx_http_auth_ldap_init,             /* postconfiguration */
    ngx_http_auth_ldap_create_main_conf, /* create main configuration */
    ngx_http_auth_ldap_init_main_conf,   /* init main configuration */
    NULL,                                /* create server configuration */
    NULL,                                /* merge server configuration */
    ngx_http_auth_ldap_create_loc_conf,  /* create location configuration */
    ngx_http_auth_ldap_merge_loc_conf    /* merge location configuration */
};

ngx_module_t ngx_http_auth_ldap_module = {
    NGX_MODULE_V1,
    &ngx_http_auth_ldap_module_ctx,      /* module context */
    ngx_http_auth_ldap_commands,         /* module directives */
    NGX_HTTP_MODULE,                     /* module type */
    NULL,                                /* init master */
    NULL,                                /* init module */
    ngx_http_auth_ldap_init_worker,      /* init process */
    NULL,                                /* init thread */
    NULL,                                /* exit thread */
    ngx_http_auth_ldap_exit_worker,      /* exit process */
    NULL,                                /* exit master */
    NGX_MODULE_V1_PADDING
};


/*** Configuration and initialization ***/

/**
 * Reads ldap_server block and sets ngx_http_auth_ldap_ldap_server as a handler of each conf value
 */
static char *
ngx_http_auth_ldap_ldap_server_block(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    char                           *rv;
    ngx_str_t                      *value, name;
    ngx_conf_t                     save;
    ngx_http_auth_ldap_server_t    *server;
    ngx_http_auth_ldap_main_conf_t *cnf = conf;

    value = cf->args->elts;

    name = value[1];

    if (ngx_strlen(name.data) == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: Missing server name in ldap_server");
        return NGX_CONF_ERROR;
    }

    if (cnf->servers == NULL) {
        if (cnf->servers_size == NGX_CONF_UNSET) {
            cnf->servers_size = NGX_HTTP_AUTH_LDAP_MAX_SERVERS_SIZE;
        }
        cnf->servers = ngx_array_create(cf->pool, cnf->servers_size, sizeof(ngx_http_auth_ldap_server_t));
        if (cnf->servers == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    server = ngx_array_push(cnf->servers);
    if (server == NULL) {
        return NGX_CONF_ERROR;
    }

    ngx_memzero(server, sizeof(*server));
    server->connect_timeout = 10000;
    server->reconnect_timeout = 10000;
    server->bind_timeout = 5000;
    server->request_timeout = 10000;
    server->alias = name;
    server->referral = 1;
    server->cacheable = 1;
    server->valid_user_dn_commas = -1;

    save = *cf;
    cf->handler = ngx_http_auth_ldap_ldap_server;
    cf->handler_conf = conf;
    rv = ngx_conf_parse(cf, NULL);
    *cf = save;

    if (rv != NGX_CONF_OK) {
        return rv;
    }

    return NGX_CONF_OK;
}

#define CONF_MSEC_VALUE(cf,value,server,x) \
if (ngx_strcmp(value[0].data, #x) == 0) { \
        ngx_msec_t _i = ngx_parse_time(&value[1], 0); \
        if (_i == (ngx_msec_t) NGX_ERROR || _i == 0) { \
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: '" #x "' value has to be a valid time unit greater than 0"); \
            return NGX_CONF_ERROR; \
        } \
        server->x = _i; \
    }
/*
 * Read a secret, such as a bind password, from a file of its own, so that it
 * need not stand in the configuration where everyone who may read that file
 * sees it, but in one whose own rights can be set, such as a container
 * secret.  The whole file is the value, less one trailing newline that an
 * editor leaves behind: a password that truly ends in a newline cannot be
 * kept this way.
 */
static char *
ngx_http_auth_ldap_read_secret_file(ngx_conf_t *cf, ngx_str_t *name,
    ngx_str_t *out)
{
    ngx_file_t       file;
    ngx_file_info_t  fi;
    ngx_str_t        path = *name;
    u_char          *buf;
    off_t            size;
    ssize_t          n;

    if (ngx_conf_full_name(cf->cycle, &path, 1) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    ngx_memzero(&file, sizeof(ngx_file_t));
    file.name = path;
    file.log = cf->log;

    file.fd = ngx_open_file(path.data, NGX_FILE_RDONLY, NGX_FILE_OPEN, 0);
    if (file.fd == NGX_INVALID_FILE) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, ngx_errno,
            "http_auth_ldap: " ngx_open_file_n " \"%V\" failed", &path);
        return NGX_CONF_ERROR;
    }

    if (ngx_fd_info(file.fd, &fi) == NGX_FILE_ERROR) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, ngx_errno,
            "http_auth_ldap: " ngx_fd_info_n " \"%V\" failed", &path);
        goto failed;
    }

    size = ngx_file_size(&fi);
    if (size < 0 || size > 65536) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "http_auth_ldap: \"%V\" is not a plausible size for a secret",
            &path);
        goto failed;
    }

    buf = ngx_pnalloc(cf->pool, (size_t) size + 1);
    if (buf == NULL) {
        goto failed;
    }

    n = ngx_read_file(&file, buf, (size_t) size, 0);
    if (n == NGX_ERROR) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, ngx_errno,
            "http_auth_ldap: " ngx_read_file_n " \"%V\" failed", &path);
        goto failed;
    }

    if (n > 0 && buf[n - 1] == LF) {
        n--;
    }
    if (n > 0 && buf[n - 1] == CR) {
        n--;
    }

    buf[n] = '\0';
    out->data = buf;
    out->len = (size_t) n;

    (void) ngx_close_file(file.fd);
    return NGX_CONF_OK;

failed:

    (void) ngx_close_file(file.fd);
    return NGX_CONF_ERROR;
}

/*
 * A copy of a value safe to put in a log line.  A login is whatever the
 * client sent, so a byte that is not printable becomes "\xHH": a newline in
 * it cannot forge a second log line, and an escape cannot move a terminal
 * that tails the log.  The backslash is escaped too, so the result reads
 * back without doubt.  Allocated in the request pool, for the log line it is
 * built for.
 */
static ngx_str_t
ngx_http_auth_ldap_log_safe(ngx_http_request_t *r, ngx_str_t *in)
{
    static u_char  hex[] = "0123456789abcdef";
    ngx_str_t      out;
    u_char        *p, c;
    size_t         i, extra = 0;

    for (i = 0; i < in->len; i++) {
        c = in->data[i];
        if (c < 0x20 || c == 0x7f || c == '\\') {
            extra += 3;
        }
    }

    out.data = ngx_pnalloc(r->pool, in->len + extra + 1);
    if (out.data == NULL) {
        ngx_str_set(&out, "");
        return out;
    }

    p = out.data;
    for (i = 0; i < in->len; i++) {
        c = in->data[i];
        if (c < 0x20 || c == 0x7f || c == '\\') {
            *p++ = '\\';
            *p++ = 'x';
            *p++ = hex[c >> 4];
            *p++ = hex[c & 0x0f];
        } else {
            *p++ = c;
        }
    }
    *p = '\0';
    out.len = p - out.data;

    return out;
}

/**
 * Called for every variable inside ldap_server block
 */
static char *
ngx_http_auth_ldap_ldap_server(ngx_conf_t *cf, ngx_command_t *dummy, void *conf)
{
    char                           *rv;
    ngx_str_t                      *value;
    ngx_http_auth_ldap_server_t    *server;
    ngx_http_auth_ldap_main_conf_t *cnf = conf;
    ngx_int_t                      i;

    /* It should be safe to just use latest server from array */
    server = ((ngx_http_auth_ldap_server_t *) cnf->servers->elts + (cnf->servers->nelts - 1));

    value = cf->args->elts;

    /* Everything this block holds is a name and a value, and most of the
       branches below read the value without looking. */
    if (cf->args->nelts < 2) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "http_auth_ldap: \"%V\" takes a value.", &value[0]);
        return NGX_CONF_ERROR;
    }

    if (ngx_strcmp(value[0].data, "url") == 0) {
        return ngx_http_auth_ldap_parse_url(cf, server);
    } else if (ngx_strcmp(value[0].data, "binddn") == 0) {
        server->bind_dn = value[1];
    } else if (ngx_strcmp(value[0].data, "binddn_passwd") == 0) {
        server->bind_dn_passwd = value[1];
    } else if (ngx_strcmp(value[0].data, "binddn_passwd_file") == 0) {
        return ngx_http_auth_ldap_read_secret_file(cf, &value[1],
            &server->bind_dn_passwd);
    } else if (ngx_strcmp(value[0].data, "user_filter") == 0) {
        server->user_filter = value[1];
    } else if (ngx_strcmp(value[0].data, "user_attributes") == 0) {
        ngx_uint_t k;

        if (server->user_attributes == NULL) {
            server->user_attributes = ngx_array_create(cf->pool,
                cf->args->nelts - 1, sizeof(ngx_str_t));
            if (server->user_attributes == NULL) {
                return NGX_CONF_ERROR;
            }
        }
        for (k = 1; k < cf->args->nelts; k++) {
            ngx_str_t *a = ngx_array_push(server->user_attributes);
            if (a == NULL) {
                return NGX_CONF_ERROR;
            }
            *a = value[k];
        }
        /*
         * The values are read in the live search, which a cached outcome
         * would skip, so a server that hands attributes on is answered
         * without the cache, the way a variable rule already is.
         */
        server->cacheable = 0;
    } else if (ngx_strcmp(value[0].data, "group_attribute") == 0) {
        server->group_attribute = value[1];
    } else if (ngx_strcmp(value[0].data, "group_attribute_is_dn") == 0) {
        if (ngx_strcmp(value[1].data, "on") == 0) {
            server->group_attribute_dn = 1;
        } else if (ngx_strcmp(value[1].data, "off") == 0) {
            server->group_attribute_dn = 0;
        } else {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                "http_auth_ldap: \"group_attribute_is_dn\" takes \"on\" or "
                "\"off\", not \"%V\".", &value[1]);
            return NGX_CONF_ERROR;
        }
    } else if (ngx_strcmp(value[0].data, "require") == 0) {
        return ngx_http_auth_ldap_parse_require(cf, server);
    } else if (ngx_strcmp(value[0].data, "satisfy") == 0) {
        return ngx_http_auth_ldap_parse_satisfy(cf, server);
    } else if (ngx_strcmp(value[0].data, "referral") == 0) {
        return ngx_http_auth_ldap_parse_referral(cf, server);
    } else if (ngx_strcmp(value[0].data, "max_down_retries") == 0) {
        i = ngx_atoi(value[1].data, value[1].len);
        if (i == NGX_ERROR) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: 'max_down_retries' value must be an integer: using default of 0");
            i = 0;
        }
        server->max_down_retries = i;
    } else if (ngx_strcmp(value[0].data, "connections") == 0) {
        i = ngx_atoi(value[1].data, value[1].len);
        if (i == NGX_ERROR || i == 0) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: 'connections' value has to be a number greater than 0");
            return NGX_CONF_ERROR;
        }
        server->connections = i;
    } else if (ngx_strcmp(value[0].data, "ssl_check_cert") == 0) {
      if (ngx_strcmp(value[1].data, "on") == 0
          || ngx_strcmp(value[1].data, "chain") == 0)
      {
      #if OPENSSL_VERSION_NUMBER >= 0x10002000
        server->ssl_check_cert = ngx_strcmp(value[1].data, "chain") == 0
            ? NGX_HTTP_AUTH_LDAP_CERT_CHAIN : NGX_HTTP_AUTH_LDAP_CERT_FULL;
      #else
      #if GNUC > 4
      #warning "http_auth_ldap: Compiling with OpenSSL < 1.0.2, certificate verification will be unavailable. OPENSSL_VERSION_NUMBER == " XSTR(OPENSSL_VERSION_NUMBER)
      #endif
        /* refused rather than logged: a configuration that asks for the
           certificate to be checked must not come up without checking it */
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
          "http_auth_ldap: \"ssl_check_cert on\" needs OpenSSL 1.0.2 or "
          "newer, and nginx was built against an older one.");
        return NGX_CONF_ERROR;
      #endif
      } else if (ngx_strcmp(value[1].data, "off") == 0) {
        server->ssl_check_cert = NGX_HTTP_AUTH_LDAP_CERT_OFF;
      } else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
          "http_auth_ldap: \"ssl_check_cert\" takes \"on\", \"chain\" or "
          "\"off\", not \"%V\".", &value[1]);
        return NGX_CONF_ERROR;
      }
    } else if (ngx_strcmp(value[0].data, "ssl_ca_dir") == 0) {
      server->ssl_ca_dir = value[1];
    } else if (ngx_strcmp(value[0].data, "ssl_ca_file") == 0) {
      server->ssl_ca_file = value[1];
    } else if (ngx_strcmp(value[0].data, "ssl_crl_file") == 0) {
      server->ssl_crl_file = value[1];
    }
    else CONF_MSEC_VALUE(cf,value,server,connect_timeout)
    else CONF_MSEC_VALUE(cf,value,server,reconnect_timeout)
    else CONF_MSEC_VALUE(cf,value,server,bind_timeout)
    else CONF_MSEC_VALUE(cf,value,server,request_timeout)
    else if (ngx_strcmp(value[0].data, "include") == 0) {
        return ngx_conf_include(cf, dummy, conf);
    } else {
        /*
         * An unknown line used to be taken and dropped.  A require rule with
         * a typo in it therefore left a server with no rule at all, which
         * lets in everyone who can bind, and said nothing about it.
         */
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "http_auth_ldap: unknown directive \"%V\" in an ldap_server "
            "block.", &value[0]);
        return NGX_CONF_ERROR;
    }

    rv = NGX_CONF_OK;

    return rv;
}

/**
 * Parse auth_ldap directive
 */
static char *
ngx_http_auth_ldap(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_auth_ldap_loc_conf_t    *cnf = conf;
    ngx_str_t                        *value = cf->args->elts;
    ngx_http_compile_complex_value_t  ccv;
    ngx_http_complex_value_t         *cv;

    /*
     * The realm is kept as a complex value and evaluated for every request,
     * so it may hold variables.  A value of "off", or one that comes out
     * empty, turns the check off for that request, the way "auth_basic off"
     * does: a map or a geo can then let some clients through without an if.
     */
    cv = ngx_palloc(cf->pool, sizeof(ngx_http_complex_value_t));
    if (cv == NULL) {
        return NGX_CONF_ERROR;
    }

    ngx_memzero(&ccv, sizeof(ngx_http_compile_complex_value_t));
    ccv.cf = cf;
    ccv.value = &value[1];
    ccv.complex_value = cv;

    if (ngx_http_compile_complex_value(&ccv) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    cnf->realm = cv;

    return NGX_CONF_OK;
}

/**
 * Parse auth_ldap_servers directive
 */
static char *
ngx_http_auth_ldap_servers(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_auth_ldap_loc_conf_t *cnf;
    ngx_http_auth_ldap_main_conf_t *mconf;
    ngx_http_auth_ldap_server_t *server, *s, **target;
    ngx_str_t *value;
    ngx_uint_t i, j;

    cnf = conf;
    mconf = ngx_http_conf_get_module_main_conf(cf, ngx_http_auth_ldap_module);

    for (i = 1; i < cf->args->nelts; i++) {
        value = &((ngx_str_t *) cf->args->elts)[i];
        server = NULL;

	if (mconf->servers == NULL) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: Using \"auth_ldap_servers\" when no \"ldap_server\" has been previously defined"
	    					     " (make sure that \"auth_ldap_servers\" goes after \"ldap_server\"s in your configuration file)", value);
            return NGX_CONF_ERROR;
	}

        for (j = 0; j < mconf->servers->nelts; j++) {
            s = &((ngx_http_auth_ldap_server_t *) mconf->servers->elts)[j];
            if (s->alias.len == value->len && ngx_memcmp(s->alias.data, value->data, s->alias.len) == 0) {
                server = s;
                break;
            }
        }

        if (server == NULL) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: Server \"%V\" has not been defined", value);
            return NGX_CONF_ERROR;
        }


        if (cnf->servers == NGX_CONF_UNSET_PTR) {
            cnf->servers = ngx_array_create(cf->pool, 4, sizeof(ngx_http_auth_ldap_server_t *));
            if (cnf->servers == NULL) {
                return NGX_CONF_ERROR;
            }
        }

        target = (ngx_http_auth_ldap_server_t **) ngx_array_push(cnf->servers);
        if (target == NULL) {
            return NGX_CONF_ERROR;
        }

        *target = server;
    }

    return NGX_CONF_OK;
}

/**
 * Give back what ldap_url_parse() took.
 *
 * It belongs to the library, not to a pool, so it is tied to the cycle the
 * configuration was read into: on a reload the old cycle goes away and this
 * runs, and on a shutdown it runs too.  Without it every reload left the
 * parsed url of every ldap_server behind in the master, for the life of the
 * process.
 */
static void
ngx_http_auth_ldap_free_urldesc(void *data)
{
    ldap_free_urldesc((LDAPURLDesc *) data);
}

/**
 * Parse URL conf parameter
 */
static char *
ngx_http_auth_ldap_parse_url(ngx_conf_t *cf, ngx_http_auth_ldap_server_t *server)
{
#if (NGX_HAVE_INET6)
    u_char v6[16];
#endif
    ngx_str_t *value;
    u_char *p;
    ngx_pool_cleanup_t *cln;

    value = cf->args->elts;

    int rc = ldap_url_parse((const char *) value[1].data, &server->ludpp);
    if (rc != LDAP_SUCCESS) {
        switch (rc) {
            case LDAP_URL_ERR_MEM:
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: Cannot allocate memory space.");
                break;

            case LDAP_URL_ERR_PARAM:
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: Invalid parameter.");
                break;

            case LDAP_URL_ERR_BADSCHEME:
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: URL doesnt begin with \"ldap[s]://\".");
                break;

            case LDAP_URL_ERR_BADENCLOSURE:
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: URL is missing trailing \">\".");
                break;

            case LDAP_URL_ERR_BADURL:
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: Invalid URL.");
                break;

            case LDAP_URL_ERR_BADHOST:
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: Host port is invalid.");
                break;

            case LDAP_URL_ERR_BADATTRS:
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: Invalid or missing attributes.");
                break;

            case LDAP_URL_ERR_BADSCOPE:
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: Invalid or missing scope string.");
                break;

            case LDAP_URL_ERR_BADFILTER:
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: Invalid or missing filter.");
                break;

            case LDAP_URL_ERR_BADEXTS:
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: Invalid or missing extensions.");
                break;
        }
        return NGX_CONF_ERROR;
    }

    cln = ngx_pool_cleanup_add(cf->pool, 0);
    if (cln == NULL) {
        ldap_free_urldesc(server->ludpp);
        server->ludpp = NULL;
        return NGX_CONF_ERROR;
    }

    cln->handler = ngx_http_auth_ldap_free_urldesc;
    cln->data = server->ludpp;

    if (server->ludpp->lud_attrs == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: No user attribute specified in auth_ldap_url.");
        return NGX_CONF_ERROR;
    }

    /*
     * RFC 4516 lets a url leave the host out, and ldap_url_parse() then
     * hands back a null pointer for it.  Everything below reads it as a
     * string, so the master process went down while it read its
     * configuration.
     */
    if (server->ludpp->lud_host == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "http_auth_ldap: auth_ldap_url names no host.");
        return NGX_CONF_ERROR;
    }

    server->url.data = ngx_palloc(cf->pool, ngx_strlen(server->ludpp->lud_scheme) + sizeof("://") - 1 +
        ngx_strlen(server->ludpp->lud_host) + sizeof(":65535"));
    if (server->url.data == NULL) {
        return NGX_CONF_ERROR;
    }
    p = ngx_sprintf(server->url.data, "%s://%s:%d%Z", server->ludpp->lud_scheme, server->ludpp->lud_host,
        server->ludpp->lud_port);
    server->url.len = p - server->url.data - 1;

    ngx_memzero(&server->parsed_url, sizeof(ngx_url_t));
    server->parsed_url.url.data = (u_char *) server->ludpp->lud_host;
    server->parsed_url.url.len = ngx_strlen(server->ludpp->lud_host);
    server->parsed_url.default_port = server->ludpp->lud_port;

    /*
     * A host that is not written as an address is a name, and a name can be
     * asked again later.  ngx_parse_url() resolves it here either way, so a
     * configuration without a resolver keeps working exactly as it did.
     */
    if (ngx_inet_addr(server->parsed_url.url.data, server->parsed_url.url.len)
            == INADDR_NONE
#if (NGX_HAVE_INET6)
        && ngx_inet6_addr(server->parsed_url.url.data,
               server->parsed_url.url.len, v6) != NGX_OK
#endif
       )
    {
        server->resolve = 1;
    }

    if (ngx_parse_url(cf->pool, &server->parsed_url) != NGX_OK) {
        if (!server->resolve) {
            /* not a name, so there is nothing a nameserver could add */
            if (server->parsed_url.err) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: %s in LDAP hostname \"%V\"",
                    server->parsed_url.err, &server->parsed_url.url);
            }
            return NGX_CONF_ERROR;
        }

        server->unresolved = 1;
        server->parsed_url.naddrs = 0;
    }

    if (ngx_strcmp(server->ludpp->lud_scheme, "ldap") == 0) {
        return NGX_CONF_OK;
#if (NGX_OPENSSL)
    } else if (ngx_strcmp(server->ludpp->lud_scheme, "ldaps") == 0) {
        ngx_http_auth_ldap_main_conf_t *halmcf =
            ngx_http_conf_get_module_main_conf(cf, ngx_http_auth_ldap_module);
        ngx_uint_t protos = NGX_SSL_SSLv2 | NGX_SSL_SSLv3 |
            NGX_SSL_TLSv1 | NGX_SSL_TLSv1_1 | NGX_SSL_TLSv1_2;
        ngx_pool_cleanup_t *cln;

        if (halmcf->ssl.ctx != NULL) {
            return NGX_CONF_OK;
        }

        /*
         * The context belongs to the configuration and goes with it, as
         * nginx does with its own: before, every reload left one behind in
         * the master, and every worker took one with it when it exited.
         */
        cln = ngx_pool_cleanup_add(cf->pool, 0);
        if (cln == NULL) {
            return NGX_CONF_ERROR;
        }

        if (ngx_ssl_create(&halmcf->ssl, protos, halmcf) != NGX_OK) {
            return NGX_CONF_ERROR;
        }

        cln->handler = ngx_ssl_cleanup_ctx;
        cln->data = &halmcf->ssl;
        return NGX_CONF_OK;
#endif
    } else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: Protocol \"%s://\" is not supported.",
            server->ludpp->lud_scheme);
        return NGX_CONF_ERROR;
    }
}

/*
 * Which nameservers a host in a url is asked of.  Without this the
 * addresses the configuration resolved are all there is, and a changed
 * answer is taken up on the next reload and not before.
 */
static char *
ngx_http_auth_ldap_resolver(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_auth_ldap_main_conf_t *halmcf = conf;
    ngx_str_t                      *value = cf->args->elts;

    if (halmcf->resolver != NULL) {
        return "is duplicate";
    }

    halmcf->resolver = ngx_resolver_create(cf, &value[1], cf->args->nelts - 1);
    if (halmcf->resolver == NULL) {
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}

/**
 * Parse "require" conf parameter
 */
static char *
ngx_http_auth_ldap_parse_require(ngx_conf_t *cf, ngx_http_auth_ldap_server_t *server)
{
    ngx_str_t *value;
    ngx_http_complex_value_t* target = NULL;
    ngx_http_auth_ldap_group_rule_t *group = NULL;
    ngx_http_compile_complex_value_t ccv;

    value = cf->args->elts;

    if (ngx_strcmp(value[1].data, "valid_user") == 0) {
        server->require_valid_user = 1;
        if (cf->args->nelts < 3) {
            return NGX_CONF_OK;
        }
        if (server->require_valid_user_dn.value.data != NULL) {
            return "is duplicate";
        }
        target = &server->require_valid_user_dn;
    } else if (ngx_strcmp(value[1].data, "user") == 0) {
        if (server->require_user == NULL) {
            server->require_user = ngx_array_create(cf->pool, 4, sizeof(ngx_http_complex_value_t));
            if (server->require_user == NULL) {
                return NGX_CONF_ERROR;
            }
        }
        target = ngx_array_push(server->require_user);
    } else if (ngx_strcmp(value[1].data, "group") == 0) {
        if (server->require_group == NULL) {
            server->require_group = ngx_array_create(cf->pool, 4,
                sizeof(ngx_http_auth_ldap_group_rule_t));
            if (server->require_group == NULL) {
                return NGX_CONF_ERROR;
            }
        }
        group = ngx_array_push(server->require_group);
        if (group == NULL) {
            return NGX_CONF_ERROR;
        }
        ngx_memzero(group, sizeof(ngx_http_auth_ldap_group_rule_t));
        group->commas = -1;
        target = &group->value;
    }

    if (target == NULL) {
       return NGX_CONF_ERROR;
    }

    ngx_memzero(&ccv, sizeof(ngx_http_compile_complex_value_t));
    ccv.cf = cf;
    ccv.value = &value[2];
    ccv.complex_value = target;
    if (ngx_http_compile_complex_value(&ccv) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    /*
     * A rule that is a variable is decided per request, and the cache key
     * cannot see it: the user, the password and the bytes of this struct are
     * all it holds.  So this server is answered without the cache.
     */
    if (target->lengths != NULL) {
        server->cacheable = 0;

        if (target == &server->require_valid_user_dn) {
            server->valid_user_dn_commas =
                (ngx_int_t) ngx_http_auth_ldap_count_commas(&value[2]);
            server->valid_user_dn_commas_min =
                ngx_http_auth_ldap_ends_in_variable(&value[2]);
        } else if (group != NULL) {
            group->commas =
                (ngx_int_t) ngx_http_auth_ldap_count_commas(&value[2]);
            group->commas_min =
                ngx_http_auth_ldap_ends_in_variable(&value[2]);
        }
    }

    return NGX_CONF_OK;
}

/**
 * Parse "satisfy" conf parameter
 */
static char *
ngx_http_auth_ldap_parse_satisfy(ngx_conf_t *cf, ngx_http_auth_ldap_server_t *server)
{
    ngx_str_t *value;
    value = cf->args->elts;

    if (ngx_strcmp(value[1].data, "all") == 0) {
        ngx_conf_log_error(NGX_LOG_NOTICE, cf, 0, "http_auth_ldap: Setting satisfy all");
        server->satisfy_all = 1;
        return NGX_CONF_OK;
    }

    if (ngx_strcmp(value[1].data, "any") == 0) {
        server->satisfy_all = 0;
        return NGX_CONF_OK;
    }

    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: Incorrect value for auth_ldap_satisfy");
    return NGX_CONF_ERROR;
}

/**
 * Parse "referral" conf parameter
 */
static char *
ngx_http_auth_ldap_parse_referral(ngx_conf_t *cf, ngx_http_auth_ldap_server_t *server)
{
    ngx_str_t *value;
    value = cf->args->elts;

    if (ngx_strcmp(value[1].data, "on") == 0) {
        server->referral = 1;
        return NGX_CONF_OK;
    }

    if (ngx_strcmp(value[1].data, "off") == 0) {
        server->referral = 0;
        return NGX_CONF_OK;
    }

    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "http_auth_ldap: Incorrect value for referral");
    return NGX_CONF_ERROR;
}

/**
 * Escape a value that goes into an LDAP search filter.
 *
 * The login name arrives in the Authorization header, so whoever asks picks
 * it.  Written into a filter as it stands, a name containing parentheses,
 * an asterisk or a backslash changes what is searched for instead of being
 * searched for: a group filter becomes one that matches any member, and a
 * user filter one that matches any user.
 *
 * The escaping is left to the library, which keeps the rules of RFC 4515 in
 * one place, and a value that cannot be escaped fails the request rather
 * than going out unescaped.
 */
static ngx_int_t
ngx_http_auth_ldap_escape_filter(ngx_http_request_t *r, ngx_str_t *in,
    ngx_str_t *out)
{
    struct berval raw, escaped;

    ngx_str_null(out);

    if (in == NULL || in->len == 0) {
        return NGX_OK;
    }

    raw.bv_val = (char *) in->data;
    raw.bv_len = in->len;

    if (ldap_bv2escaped_filter_value(&raw, &escaped) != 0) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
            "http_auth_ldap: the value \"%V\" could not be escaped for a filter",
            in);
        return NGX_ERROR;
    }

    out->len = escaped.bv_len;
    out->data = ngx_pnalloc(r->pool, escaped.bv_len);

    if (out->data == NULL) {
        ber_memfree(escaped.bv_val);
        return NGX_ERROR;
    }

    ngx_memcpy(out->data, escaped.bv_val, escaped.bv_len);
    ber_memfree(escaped.bv_val);

    return NGX_OK;
}

/**
 * Create main config which will store ldap_servers array
 */
static void *
ngx_http_auth_ldap_create_main_conf(ngx_conf_t *cf)
{
    ngx_http_auth_ldap_main_conf_t *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_auth_ldap_main_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->cache_enabled = NGX_CONF_UNSET;
    conf->cache_expiration_time = NGX_CONF_UNSET_MSEC;
    conf->cache_size = NGX_CONF_UNSET_SIZE;
    conf->servers_size = NGX_CONF_UNSET;
    conf->resolver_timeout = NGX_CONF_UNSET_MSEC;

    return conf;
}

#if (NGX_OPENSSL)
static void
ngx_http_auth_ldap_free_store(void *data)
{
    X509_STORE_free(data);
}
#endif

static char *
ngx_http_auth_ldap_init_main_conf(ngx_conf_t *cf, void *parent)
{
    ngx_http_auth_ldap_main_conf_t *conf = parent;

#if (NGX_OPENSSL)
    /*
     * Every server that verifies a certificate gets a trust store of its
     * own, loaded here, where all the blocks have been read: the SSL context
     * is one for the whole configuration, so a store loaded into it would be
     * the store of every server at once.  A named authority that cannot be
     * loaded fails the configuration rather than leaving a server that
     * trusts whatever happens to be in the store of the system.
     */
    if (conf->servers != NULL) {
        ngx_uint_t i;

        for (i = 0; i < conf->servers->nelts; i++) {
            ngx_http_auth_ldap_server_t *server =
                &((ngx_http_auth_ldap_server_t *) conf->servers->elts)[i];
            ngx_pool_cleanup_t *cln;
            X509_STORE *store;
            int rc;

            if (!server->ssl_check_cert) {
                continue;
            }

            store = X509_STORE_new();
            if (store == NULL) {
                return NGX_CONF_ERROR;
            }

            cln = ngx_pool_cleanup_add(cf->pool, 0);
            if (cln == NULL) {
                X509_STORE_free(store);
                return NGX_CONF_ERROR;
            }
            cln->handler = ngx_http_auth_ldap_free_store;
            cln->data = store;

            if (server->ssl_ca_file.data || server->ssl_ca_dir.data) {
                rc = X509_STORE_load_locations(store,
                    (char *) server->ssl_ca_file.data,
                    (char *) server->ssl_ca_dir.data);
            } else {
                rc = X509_STORE_set_default_paths(store);
            }

            if (rc != 1) {
                unsigned long error_code = ERR_get_error();

                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                    "http_auth_ldap: the certificate authorities of \"%V\" "
                    "could not be loaded: %s", &server->alias,
                    ERR_error_string(error_code, NULL));
                return NGX_CONF_ERROR;
            }

            /*
             * A revocation list, where one is named, goes into the same
             * store, and the store is told to look at it.  Only the
             * certificate of the directory is held against it and not the
             * authorities above it: a list for every link of the chain is
             * what X509_V_FLAG_CRL_CHECK_ALL asks for, and an authority
             * that publishes none would then verify nothing at all.
             */
            if (server->ssl_crl_file.data) {
                X509_LOOKUP *lookup;

                lookup = X509_STORE_add_lookup(store, X509_LOOKUP_file());

                if (lookup == NULL
                    || X509_load_crl_file(lookup,
                           (char *) server->ssl_crl_file.data,
                           X509_FILETYPE_PEM) != 1)
                {
                    unsigned long error_code = ERR_get_error();

                    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                        "http_auth_ldap: the revocation list of \"%V\" could "
                        "not be loaded: %s", &server->alias,
                        ERR_error_string(error_code, NULL));
                    return NGX_CONF_ERROR;
                }

                X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK);
            }

            server->ssl_store = store;
        }
    }
#endif

    if (conf->resolver_timeout == NGX_CONF_UNSET_MSEC) {
        conf->resolver_timeout = 30000;
    }

    if (conf->servers != NULL) {
        ngx_uint_t i;

        for (i = 0; i < conf->servers->nelts; i++) {
            ngx_http_auth_ldap_server_t *server =
                &((ngx_http_auth_ldap_server_t *) conf->servers->elts)[i];

            server->resolver = conf->resolver;
            server->resolver_timeout = conf->resolver_timeout;

            if (server->unresolved && server->resolver == NULL) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                    "http_auth_ldap: the host \"%V\" of \"%V\" could not be "
                    "resolved, and no auth_ldap_resolver is configured to "
                    "ask it of later", &server->parsed_url.url,
                    &server->alias);
                return NGX_CONF_ERROR;
            }
        }
    }

    if (conf->cache_enabled == NGX_CONF_UNSET) {
        conf->cache_enabled = 0;
    }
    if (conf->cache_enabled == 0) {
        return NGX_CONF_OK;
    }

    if (conf->cache_size == NGX_CONF_UNSET_SIZE) {
        conf->cache_size = 100;
    }
    if (conf->cache_size < 100) {
        ngx_conf_log_error(NGX_LOG_ERR, cf, 0, "http_auth_ldap: auth_ldap_cache_size cannot be smaller than 100 entries.");
        return NGX_CONF_ERROR;
    }

    if (conf->cache_expiration_time == NGX_CONF_UNSET_MSEC) {
        conf->cache_expiration_time = 10000;
    }
    if (conf->cache_expiration_time < 1000) {
        ngx_conf_log_error(NGX_LOG_ERR, cf, 0, "http_auth_ldap: auth_ldap_cache_expiration_time cannot be smaller than 1000 ms.");
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}

/**
 * Create location conf
 */
static void *
ngx_http_auth_ldap_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_auth_ldap_loc_conf_t *conf;
    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_auth_ldap_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }
    conf->servers = NGX_CONF_UNSET_PTR;

    return conf;
}

/**
 * Merge location conf
 */
static char *
ngx_http_auth_ldap_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_auth_ldap_loc_conf_t *prev = parent;
    ngx_http_auth_ldap_loc_conf_t *conf = child;

    if (conf->realm == NULL) {
        conf->realm = prev->realm;
    }
    ngx_conf_merge_ptr_value(conf->servers, prev->servers, NULL);

    return NGX_CONF_OK;
}

static ngx_int_t
ngx_http_auth_ldap_init_worker(ngx_cycle_t *cycle)
{
    ngx_int_t rc;

    if (ngx_process != NGX_PROCESS_SINGLE && ngx_process != NGX_PROCESS_WORKER) {
        return NGX_OK;
    }

    rc = ngx_http_auth_ldap_init_cache(cycle);
    if (rc != NGX_OK) {
        return rc;
    }

    rc = ngx_http_auth_ldap_init_connections(cycle);
    if (rc != NGX_OK) {
        return rc;
    }

    return NGX_OK;
}

/**
 * Close what this worker opened, before nginx looks for leftovers.
 *
 * The connections live for as long as the worker does, and the pool cleanup
 * that frees them runs when the cycle pool is destroyed -- which is after
 * nginx has already walked its connection array and written "open socket
 * left in connection" for every one of them, once per reload.  This handler
 * runs before that walk.
 */
static void
ngx_http_auth_ldap_exit_worker(ngx_cycle_t *cycle)
{
    ngx_uint_t i, j;
    ngx_http_auth_ldap_connection_t **cp;
    ngx_http_auth_ldap_main_conf_t *halmcf;
    ngx_http_auth_ldap_server_t *server;

    if (ngx_process != NGX_PROCESS_SINGLE && ngx_process != NGX_PROCESS_WORKER) {
        return;
    }

    halmcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_auth_ldap_module);
    if (halmcf == NULL || halmcf->servers == NULL) {
        return;
    }

    for (i = 0; i < halmcf->servers->nelts; i++) {
        server = &((ngx_http_auth_ldap_server_t *) halmcf->servers->elts)[i];
        if (server->conns == NULL) {
            continue;
        }

        cp = server->conns->elts;
        for (j = 0; j < server->conns->nelts; j++) {
            if (cp[j]->reconnect_event.timer_set) {
                ngx_del_timer(&cp[j]->reconnect_event);
            }

            /* so that closing does not schedule a reconnect on the way out */
            cp[j]->state = STATE_DISCONNECTED;
            ngx_http_auth_ldap_close_connection(cp[j]);
        }
    }
}

/**
 * Init module and add ldap auth handler to NGX_HTTP_ACCESS_PHASE
 */
/*
 * $ldap_user_dn: the DN of the user this request authenticated as, whether
 * it was searched for or built from a template.  Not found when no auth_ldap
 * ran, or when it did not reach a user.
 */
static ngx_int_t
ngx_http_auth_ldap_variable_user_dn(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_auth_ldap_ctx_t *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_auth_ldap_module);
    if (ctx == NULL || ctx->user_dn.data == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }

    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;
    v->len = ctx->user_dn.len;
    v->data = ctx->user_dn.data;

    return NGX_OK;
}

/*
 * $ldap_attr_<name>: the first value the search read for <name>, where the
 * server was told to read it with user_attributes.  Not found when no such
 * attribute was read.  The lookup ignores case, as attribute names do.
 */
static ngx_int_t
ngx_http_auth_ldap_variable_attr(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t                 *name = (ngx_str_t *) data;
    ngx_http_auth_ldap_ctx_t  *ctx;
    ngx_http_auth_ldap_attr_t *a;
    ngx_str_t                  want;
    ngx_uint_t                 i;
    size_t                     plen = sizeof("ldap_attr_") - 1;

    ctx = ngx_http_get_module_ctx(r, ngx_http_auth_ldap_module);
    if (ctx == NULL || ctx->attrs == NULL || name->len <= plen) {
        v->not_found = 1;
        return NGX_OK;
    }

    want.data = name->data + plen;
    want.len = name->len - plen;

    a = ctx->attrs->elts;
    for (i = 0; i < ctx->attrs->nelts; i++) {
        if (a[i].name.len == want.len
            && ngx_strncasecmp(a[i].name.data, want.data, want.len) == 0)
        {
            v->valid = 1;
            v->no_cacheable = 1;
            v->not_found = 0;
            v->len = a[i].value.len;
            v->data = a[i].value.data;
            return NGX_OK;
        }
    }

    v->not_found = 1;
    return NGX_OK;
}

static ngx_int_t
ngx_http_auth_ldap_init(ngx_conf_t *cf)
{
    ngx_http_handler_pt *h;
    ngx_http_core_main_conf_t *cmcf;
    ngx_http_variable_t *var;
    ngx_str_t name_dn = ngx_string("ldap_user_dn");
    ngx_str_t name_attr = ngx_string("ldap_attr_");

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_ACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_auth_ldap_handler;

    var = ngx_http_add_variable(cf, &name_dn, NGX_HTTP_VAR_NOCACHEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }
    var->get_handler = ngx_http_auth_ldap_variable_user_dn;

    var = ngx_http_add_variable(cf, &name_attr,
        NGX_HTTP_VAR_PREFIX | NGX_HTTP_VAR_NOCACHEABLE);
    if (var == NULL) {
        return NGX_ERROR;
    }
    var->get_handler = ngx_http_auth_ldap_variable_attr;

    return NGX_OK;
}


/*** Authentication cache ***/

static ngx_int_t
ngx_http_auth_ldap_init_cache(ngx_cycle_t *cycle)
{
    ngx_http_auth_ldap_main_conf_t *conf;
    ngx_uint_t want, count, i;
    ngx_http_auth_ldap_cache_t *cache;
    static const uint16_t primes[] = {
        13, 53, 101, 151, 199, 263, 317, 383, 443, 503,
        577, 641, 701, 769, 839, 911, 983, 1049, 1109,
        1291, 1361, 1493, 1559, 1667, 1871, 1931, 2083,
        2297, 2411, 2593, 2791, 2999, 3181, 3361, 3557,
        3739, 3917, 4079
    };

    conf = (ngx_http_auth_ldap_main_conf_t *) ngx_http_cycle_get_module_main_conf(cycle, ngx_http_auth_ldap_module);
    if (conf == NULL || !conf->cache_enabled) {
        return NGX_OK;
    }

    want = (conf->cache_size + 7) / 8;
    count = 0;
    for (i = 0; i < sizeof(primes)/sizeof(primes[0]); i++) {
        count = primes[i];
        if (count >= want) {
            break;
        }
    }

    if (count < want) {
        ngx_log_error(NGX_LOG_NOTICE, cycle->log, 0,
            "http_auth_ldap: auth_ldap_cache_size is larger than this "
            "module can hold, caching at most %ui entries", count * 8);
    }

    cache = &ngx_http_auth_ldap_cache;
    cache->expiration_time = conf->cache_expiration_time;
    cache->num_buckets = count;
    cache->elts_per_bucket = 8;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, cycle->log, 0, "http_auth_ldap: Allocating %ud bytes of LDAP cache.",
        cache->num_buckets * cache->elts_per_bucket * sizeof(ngx_http_auth_ldap_cache_elt_t));

    cache->buckets = (ngx_http_auth_ldap_cache_elt_t *) ngx_calloc(count * 8 * sizeof(ngx_http_auth_ldap_cache_elt_t), cycle->log);
    if (cache->buckets == NULL) {
        ngx_log_error(NGX_LOG_ERR, cycle->log, 0, "http_auth_ldap: Unable to allocate memory for LDAP cache.");
        return NGX_ERROR;
    }

    return NGX_OK;
}

static ngx_int_t
ngx_http_auth_ldap_check_cache(ngx_http_request_t *r,
    ngx_http_auth_ldap_cache_t *cache, ngx_http_auth_ldap_server_t *server,
    ngx_http_auth_ldap_cache_key_t *key)
{
    ngx_http_auth_ldap_cache_elt_t *elt;
    ngx_md5_t md5ctx;
    ngx_msec_t time_limit;
    ngx_uint_t i;

    key->bucket = NULL;

    if (!server->cacheable) {
        return -1;
    }

    key->small_hash = ngx_murmur_hash2(r->headers_in.user.data, r->headers_in.user.len) ^ (uint32_t) (ngx_uint_t) server;

    ngx_md5_init(&md5ctx);
    ngx_md5_update(&md5ctx, r->headers_in.user.data, r->headers_in.user.len);
    ngx_md5_update(&md5ctx, server, offsetof(ngx_http_auth_ldap_server_t, free_connections));
    ngx_md5_update(&md5ctx, r->headers_in.passwd.data, r->headers_in.passwd.len);
    ngx_md5_final(key->big_hash, &md5ctx);

    key->bucket = &cache->buckets[key->small_hash % cache->num_buckets];

    elt = key->bucket;
    time_limit = ngx_current_msec - cache->expiration_time;
    for (i = 0; i < cache->elts_per_bucket; i++, elt++) {
        if (elt->small_hash == key->small_hash &&
                elt->time > time_limit &&
                memcmp(elt->big_hash, key->big_hash, 16) == 0) {
            return elt->outcome;
        }
    }

    return -1;
}

static void
ngx_http_auth_ldap_update_cache(ngx_http_auth_ldap_cache_key_t *key,
        ngx_http_auth_ldap_cache_t *cache, ngx_flag_t outcome)
{
    ngx_http_auth_ldap_cache_elt_t *elt, *oldest_elt;
    ngx_uint_t i;

    elt = key->bucket;
    oldest_elt = elt;

    /* from the second entry on, and all of them: the loop used to advance
       the pointer and the index together and left the last slot alone */
    for (i = 1; i < cache->elts_per_bucket; i++) {
        if (elt[i].time < oldest_elt->time) {
            oldest_elt = &elt[i];
        }
    }

    oldest_elt->time = ngx_current_msec;
    oldest_elt->outcome = outcome;
    oldest_elt->small_hash = key->small_hash;
    ngx_memcpy(oldest_elt->big_hash, key->big_hash, 16);
}


/*** OpenLDAP SockBuf implementation over nginx socket functions ***/

static int
ngx_http_auth_ldap_sb_setup(Sockbuf_IO_Desc *sbiod, void *arg)
{
    sbiod->sbiod_pvt = arg;
    return 0;
}

static int
ngx_http_auth_ldap_sb_remove(Sockbuf_IO_Desc *sbiod)
{
    ngx_http_auth_ldap_connection_t *c = (ngx_http_auth_ldap_connection_t *)sbiod->sbiod_pvt;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0, "ngx_http_auth_ldap_sb_remove()");
    (void)c; /* 'c' would be left unused on debug builds */

    sbiod->sbiod_pvt = NULL;
    return 0;
}

static int
ngx_http_auth_ldap_sb_close(Sockbuf_IO_Desc *sbiod)
{
    ngx_http_auth_ldap_connection_t *c = (ngx_http_auth_ldap_connection_t *)sbiod->sbiod_pvt;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0, "ngx_http_auth_ldap_sb_close()");

    if (!c->conn.connection->read->error && !c->conn.connection->read->eof) {
        if (ngx_shutdown_socket(c->conn.connection->fd, SHUT_RDWR) == -1) {
            ngx_connection_error(c->conn.connection, ngx_socket_errno, ngx_shutdown_socket_n " failed");
            ngx_http_auth_ldap_close_connection(c);
            return -1;
        }
    }

    return 0;
}

static int
ngx_http_auth_ldap_sb_ctrl(Sockbuf_IO_Desc *sbiod, int opt, void *arg)
{
    ngx_http_auth_ldap_connection_t *c = (ngx_http_auth_ldap_connection_t *)sbiod->sbiod_pvt;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0, "ngx_http_auth_ldap_sb_ctrl(opt=%d)", opt);

    switch (opt) {
        case LBER_SB_OPT_DATA_READY:
            if (c->conn.connection->read->ready) {
                return 1;
            }
            return 0;
    }

    return 0;
}

static ber_slen_t
ngx_http_auth_ldap_sb_read(Sockbuf_IO_Desc *sbiod, void *buf, ber_len_t len)
{
    ngx_http_auth_ldap_connection_t *c = (ngx_http_auth_ldap_connection_t *)sbiod->sbiod_pvt;
    ber_slen_t ret;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0, "ngx_http_auth_ldap_sb_read(len=%d)", len);

    ret = c->conn.connection->recv(c->conn.connection, buf, len);
    if (ret < 0) {
        errno = (ret == NGX_AGAIN) ? NGX_EAGAIN : NGX_ECONNRESET;
        return -1;
    }

    return ret;
}

static ber_slen_t
ngx_http_auth_ldap_sb_write(Sockbuf_IO_Desc *sbiod, void *buf, ber_len_t len)
{
    ngx_http_auth_ldap_connection_t *c = (ngx_http_auth_ldap_connection_t *)sbiod->sbiod_pvt;
    ber_slen_t ret;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0, "ngx_http_auth_ldap_sb_write(len=%d)", len);

    ret = c->conn.connection->send(c->conn.connection, buf, len);
    if (ret < 0) {
        errno = (ret == NGX_AGAIN) ? NGX_EAGAIN : NGX_ECONNRESET;
        return 0;
    }

    return ret;
}

static Sockbuf_IO ngx_http_auth_ldap_sbio =
{
    ngx_http_auth_ldap_sb_setup,
    ngx_http_auth_ldap_sb_remove,
    ngx_http_auth_ldap_sb_ctrl,
    ngx_http_auth_ldap_sb_read,
    ngx_http_auth_ldap_sb_write,
    ngx_http_auth_ldap_sb_close
};


/*** Asynchronous LDAP connection handling ***/

/*
 * A worker that is shutting down, for a quit or for the reload that replaces
 * it, makes no new connection.  nginx lets such a worker go once it has no
 * timer left that it may not cancel, and a directory that cannot be reached
 * used to give it one for ever: every failed attempt armed the next.  The
 * worker stayed, with its master after a quit, and one generation more after
 * every reload.  The timer is cancelable as well, so one that is already
 * armed does not hold the worker either; the connections are closed in the
 * exit handler.
 */
static void
ngx_http_auth_ldap_schedule_reconnect(ngx_http_auth_ldap_connection_t *c,
    ngx_msec_t delay)
{
    if (ngx_exiting || ngx_terminate) {
        return;
    }

    ngx_add_timer(&c->reconnect_event, delay);
}

static void
ngx_http_auth_ldap_close_connection(ngx_http_auth_ldap_connection_t *c)
{
    ngx_queue_t *q;

    if (c->closing) {
        return;
    }

    c->closing = 1;

    if (c->ld) {
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: Unbinding from the server \"%V\")",
            &c->server->url);
        ldap_unbind_ext(c->ld, NULL, NULL);
        /* Unbind is always synchronous, even though the function name does not end with an '_s'. */
        c->ld = NULL;
    }

    if (c->conn.connection) {
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: Closing connection (fd=%d)",
            c->conn.connection->fd);

#if (NGX_OPENSSL)
        if (c->conn.connection->ssl) {
            c->conn.connection->ssl->no_wait_shutdown = 1;
            (void) ngx_ssl_shutdown(c->conn.connection);
        }
#endif

        ngx_close_connection(c->conn.connection);
        c->conn.connection = NULL;
    }

    q = ngx_queue_head(&c->server->free_connections);
    while (q != ngx_queue_sentinel(&c->server->free_connections)) {
        if (q == &c->queue) {
            ngx_queue_remove(q);
            break;
        }
        q = ngx_queue_next(q);
    }

    /*
     * The request that held this connection keeps a pointer to it, and
     * would hand a connection that is gone back to the pool.
     */
    if (c->rctx != NULL) {
        c->rctx->c = NULL;
    }

    c->rctx = NULL;
    c->bound_as_user = 0;
    if (c->state != STATE_DISCONNECTED) {
        c->state = STATE_DISCONNECTED;
        ngx_http_auth_ldap_schedule_reconnect(c, c->server->reconnect_timeout);
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: Connection scheduled for reconnection in %d ms", c->server->reconnect_timeout);
    }

    c->closing = 0;
}

static void
ngx_http_auth_ldap_wake_request(ngx_http_request_t *r)
{
    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: Waking authentication request \"%V\"",
        &r->request_line);
    ngx_http_core_run_phases(r);
}

static int
ngx_http_auth_ldap_get_connection(ngx_http_auth_ldap_ctx_t *ctx)
{
    ngx_http_auth_ldap_server_t *server;
    ngx_queue_t *q;
    ngx_http_auth_ldap_connection_t *c;

    /*
     * If we already have a connection, just say we got them one.
     */
    if (ctx->c != NULL)
        return 1;

    server = ctx->server;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, ctx->r->connection->log, 0, "http_auth_ldap: Wants a free connection to \"%V\"",
        &server->alias);

    if (!ngx_queue_empty(&server->free_connections)) {
        q = ngx_queue_last(&server->free_connections);
        ngx_queue_remove(q);
        c = ngx_queue_data(q, ngx_http_auth_ldap_connection_t, queue);
        c->rctx = ctx;
        ctx->c = c;
        ctx->replied = 0;
        return 1;
    }

    q = ngx_queue_next(&server->waiting_requests);
    while (q != ngx_queue_sentinel(&server->waiting_requests)) {
        if (q == &ctx->queue) {
            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, ctx->r->connection->log, 0, "http_auth_ldap: Tried to insert a same request");
            return 0;
        }
        q = ngx_queue_next(q);
    }
    ngx_queue_insert_head(&server->waiting_requests, &ctx->queue);
    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, ctx->r->connection->log, 0, "http_auth_ldap: No connection available at the moment, waiting...");
    return 0;
}

static void
ngx_http_auth_ldap_return_connection(ngx_http_auth_ldap_connection_t *c)
{
    ngx_queue_t *q;
    ngx_flag_t free;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: Marking the connection to \"%V\" as free",
        &c->server->alias);

    if (c->rctx != NULL) {
        c->rctx->c = NULL;
        c->rctx = NULL;
        c->msgid = -1;

        /*
         * A request that gives up, on its request_timeout or because its
         * pool goes, hands back the connection in whatever state it left it
         * in.  An operation may still be running on it, and when that is
         * the bind of the user, the directory answers it a moment later
         * and the connection is bound as that user from then on: the next
         * request searched with that user's rights and never knew.  A
         * connection that is not idle and bound as the bind DN is closed,
         * and the reconnect makes and binds it again.
         */
        if (c->state != STATE_READY || c->bound_as_user) {
            ngx_log_error(NGX_LOG_INFO, c->log, 0,
                "http_auth_ldap: a connection to \"%V\" was given back "
                "busy or bound as a user, so it is closed",
                &c->server->alias);
            ngx_http_auth_ldap_close_connection(c);
        }
    }

    /*
     * The same scan the other direction makes: inserting a connection that
     * is already in the queue links it to itself, and every later walk over
     * the queue then runs until it is stopped from outside.  A connection
     * that is no longer usable does not go in at all -- the next request
     * would take it out and bind on a handle that is gone.  Either way the
     * waiting requests are still woken: this may be the last call that can.
     */
    free = c->state == STATE_READY && c->ld != NULL;

    for (q = ngx_queue_head(&c->server->free_connections);
         q != ngx_queue_sentinel(&c->server->free_connections);
         q = ngx_queue_next(q))
    {
        if (q == &c->queue) {
            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0,
                "http_auth_ldap: the connection to \"%V\" is already free",
                &c->server->alias);
            free = 0;
            break;
        }
    }

    if (free) {
        ngx_queue_insert_head(&c->server->free_connections, &c->queue);
    }

    if (!ngx_queue_empty(&c->server->waiting_requests)) {
        q = ngx_queue_last(&c->server->waiting_requests);
        ngx_queue_remove(q);
        /*
         * ngx_queue_remove() leaves the node pointing at its former
         * neighbours unless nginx was built with --with-debug, so the node
         * is put back into the empty state it had before it was linked.
         * The request cleanup below reads it to decide whether it still
         * has to unlink anything.
         */
        ngx_queue_init(q);
        ngx_http_auth_ldap_wake_request((ngx_queue_data(q, ngx_http_auth_ldap_ctx_t, queue))->r);
    }
}

static void
ngx_http_auth_ldap_reply_connection(ngx_http_auth_ldap_connection_t *c, int error_code, char* error_msg)
{
    ngx_http_auth_ldap_ctx_t *ctx = c->rctx;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: LDAP request to \"%V\" has finished",
        &c->server->alias);

    ctx->replied = 1;
    ctx->error_code = error_code;
    if (error_msg) {
        ctx->error_msg.len = ngx_strlen(error_msg);
        ctx->error_msg.data = ngx_palloc(ctx->r->pool, ctx->error_msg.len);
        ngx_memcpy(ctx->error_msg.data, error_msg, ctx->error_msg.len);
    } else {
        ctx->error_msg.len = 0;
        ctx->error_msg.data = NULL;
    }

    ngx_http_auth_ldap_wake_request(ctx->r);
}

static void
ngx_http_auth_ldap_dummy_write_handler(ngx_event_t *wev)
{
    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, wev->log, 0, "http_auth_ldap: Dummy write handler");

    if (ngx_handle_write_event(wev, 0) != NGX_OK) {
        ngx_http_auth_ldap_close_connection(((ngx_connection_t *) wev->data)->data);
    }
}


#if (NGX_OPENSSL)
/* Make sure the event handlers are activated. */
static ngx_int_t
ngx_http_auth_ldap_restore_handlers(ngx_connection_t *conn)
{
    ngx_int_t rc;

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, conn->log, 0, "http_auth_ldap: Restoring event handlers. read=%d write=%d", conn->read->active, conn->write->active);

    if (!conn->read->active) {
        rc = ngx_add_event(conn->read, NGX_READ_EVENT, 0);
        if (rc != NGX_OK) {
            return rc;
        }
    }

    if (!conn->write->active &&
        (conn->write->handler != ngx_http_auth_ldap_dummy_write_handler)) {
        rc = ngx_add_event(conn->write, NGX_WRITE_EVENT, 0);
        if (rc != NGX_OK) {
            return rc;
        }
    }

    return NGX_OK;
}
#endif

static void
ngx_http_auth_ldap_connection_established(ngx_http_auth_ldap_connection_t *c)
{
    ngx_connection_t *conn;
    Sockbuf *sb;
    ngx_int_t rc;
    struct berval cred;

    conn = c->conn.connection;
    ngx_del_timer(conn->read);
    conn->write->handler = ngx_http_auth_ldap_dummy_write_handler;


    /* Initialize OpenLDAP on the connection */

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: Initializing connection using URL \"%V\"", &c->server->url);

    rc = ldap_init_fd(c->conn.connection->fd, LDAP_PROTO_EXT, (const char *) c->server->url.data, &c->ld);
    if (rc != LDAP_SUCCESS) {
        ngx_log_error(NGX_LOG_ERR, c->log, errno, "http_auth_ldap: ldap_init_fd() failed (%d: %s)", rc, ldap_err2string(rc));
        ngx_http_auth_ldap_close_connection(c);
        return;
    }

    if (c->server->referral == 0) {
        rc = ldap_set_option(c->ld, LDAP_OPT_REFERRALS, LDAP_OPT_OFF);
        if (rc != LDAP_OPT_SUCCESS) {
            ngx_log_error(NGX_LOG_ERR, c->log, 0, "http_auth_ldap: ldap_set_option() failed (%d: %s)", rc, ldap_err2string(rc));
            ngx_http_auth_ldap_close_connection(c);
            return;
        }
    }

    rc = ldap_get_option(c->ld, LDAP_OPT_SOCKBUF, (void *) &sb);
    if (rc != LDAP_OPT_SUCCESS) {
        ngx_log_error(NGX_LOG_ERR, c->log, 0, "http_auth_ldap: ldap_get_option() failed (%d: %s)", rc, ldap_err2string(rc));
        ngx_http_auth_ldap_close_connection(c);
        return;
    }

    ber_sockbuf_add_io(sb, &ngx_http_auth_ldap_sbio, LBER_SBIOD_LEVEL_PROVIDER, (void *) c);

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: Connection initialized");


    /* Perform initial bind to the server */

    cred.bv_val = (char *) c->server->bind_dn_passwd.data;
    cred.bv_len = c->server->bind_dn_passwd.len;
    rc = ldap_sasl_bind(c->ld, (const char *) c->server->bind_dn.data, LDAP_SASL_SIMPLE, &cred, NULL, NULL, &c->msgid);
    if (rc != LDAP_SUCCESS) {
        ngx_log_error(NGX_LOG_ERR, c->log, 0, "http_auth_ldap: ldap_sasl_bind() failed (%d: %s)",
            rc, ldap_err2string(rc));
        ngx_http_auth_ldap_close_connection(c);
        return;
    }
    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: ldap_sasl_bind() -> msgid=%d", c->msgid);

    c->state = STATE_INITIAL_BINDING;
    ngx_add_timer(c->conn.connection->read, c->server->bind_timeout);
    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: bind_timeout=%d", c->server->bind_timeout);
}

#if (NGX_OPENSSL)
static void
ngx_http_auth_ldap_ssl_handshake_handler(ngx_connection_t *conn, ngx_flag_t validate)
{
    ngx_http_auth_ldap_connection_t *c;
    c = conn->data;

    if (conn->ssl->handshaked) {
        #if OPENSSL_VERSION_NUMBER >= 0x10002000
        if (validate) { // verify remote certificate if requested
          X509 *cert = SSL_get_peer_certificate(conn->ssl->connection);
          long chain_verified;
          int addr_verified;
          char *hostname = c->server->ludpp->lud_host;

          if (cert == NULL) {
            ngx_log_error(NGX_LOG_ERR, c->log, 0,
              "http_auth_ldap: the server presented no certificate");
            ngx_http_auth_ldap_close_connection(c);
            return;
          }

          if (hostname == NULL) {
            ngx_log_error(NGX_LOG_ERR, c->log, 0,
              "http_auth_ldap: the url of the server names no host, so the "
              "certificate it presents cannot be held against one");
            X509_free(cert);
            ngx_http_auth_ldap_close_connection(c);
            return;
          }

          chain_verified = SSL_get_verify_result(conn->ssl->connection);

          if (chain_verified != X509_V_OK) {
            ngx_log_error(NGX_LOG_ERR, c->log, 0,
              "http_auth_ldap: the certificate of the server did not verify: "
              "error %l, %s",
              chain_verified, X509_verify_cert_error_string(chain_verified));
            X509_free(cert);
            ngx_http_auth_ldap_close_connection(c);
            return;
          }

          /*
           * "chain" asks for the chain and nothing else: a directory whose
           * certificate names something other than the way it is reached is
           * then still its directory, and the configuration said so.
           */
          if (c->server->ssl_check_cert == NGX_HTTP_AUTH_LDAP_CERT_CHAIN) {
            X509_free(cert);
            conn->read->handler = &ngx_http_auth_ldap_read_handler;
            ngx_http_auth_ldap_restore_handlers(conn);
            ngx_http_auth_ldap_connection_established(c);
            return;
          }

          /*
           * 1 is a match, 0 is none, and anything below that is a failure of
           * the check itself: all of them are "not verified".  A partial
           * wildcard is refused, and so is the common name: RFC 9525 says a
           * name belongs in a subject alternative name, and a certificate
           * that carries none names nothing this can be held against.  Where
           * that is the certificate one has, "chain" is the setting for it.
           */
          addr_verified = X509_check_host(cert, hostname, 0,
              X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS
              | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT, NULL);

          if (addr_verified != 1) {
            size_t len = 0;
            const unsigned char *addr = NULL;

            /*
             * The address of the peer is the one the module put into its
             * peer connection; nginx does not fill in sockaddr on a
             * connection it dialled out, and reading it there is a null
             * dereference the moment a name does not match.
             */
            struct sockaddr *peer = c->conn.sockaddr;

            switch (peer != NULL ? peer->sa_family : AF_UNSPEC) {
            case AF_INET:
              addr = (const unsigned char *)
                     &((struct sockaddr_in *) peer)->sin_addr;
              len = 4;
              break;
#if (NGX_HAVE_INET6)
            case AF_INET6:
              addr = (const unsigned char *)
                     &((struct sockaddr_in6 *) peer)->sin6_addr;
              len = 16;
              break;
#endif
            default:
              break;
            }

            if (addr != NULL) {
              addr_verified = X509_check_ip(cert, addr, len, 0);
            }
          }

          X509_free(cert);

          if (addr_verified != 1) {
            ngx_log_error(NGX_LOG_ERR, c->log, 0,
              "http_auth_ldap: the certificate of the server names neither "
              "\"%s\" nor the address it was reached at", hostname);
            ngx_http_auth_ldap_close_connection(c);
            return;
          }
        }
        #endif

        // handshaked validation successful -- or not required in the first place
        conn->read->handler = &ngx_http_auth_ldap_read_handler;
        ngx_http_auth_ldap_restore_handlers(conn);
        ngx_http_auth_ldap_connection_established(c);
        return;
    }
    else { // handshake failed
      ngx_log_error(NGX_LOG_ERR, c->log, 0, "http_auth_ldap: SSL handshake failed");
      ngx_http_auth_ldap_close_connection(c);
    }
}

static void
ngx_http_auth_ldap_ssl_handshake_validating_handler(ngx_connection_t *conn)
{ ngx_http_auth_ldap_ssl_handshake_handler(conn, 1); }

static void
ngx_http_auth_ldap_ssl_handshake_non_validating_handler(ngx_connection_t *conn)
{ ngx_http_auth_ldap_ssl_handshake_handler(conn, 0); }

typedef void (*ngx_http_auth_ldap_ssl_callback)(ngx_connection_t *conn);

static void
ngx_http_auth_ldap_ssl_handshake(ngx_http_auth_ldap_connection_t *c)
{
    ngx_int_t rc;

    c->conn.connection->pool = c->pool;
    rc = ngx_ssl_create_connection(c->ssl, c->conn.connection, NGX_SSL_BUFFER | NGX_SSL_CLIENT);
    if (rc != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, c->log, 0, "http_auth_ldap: SSL initialization failed");
        ngx_http_auth_ldap_close_connection(c);
        return;
    }

    c->log->action = "SSL handshaking to LDAP server";
    ngx_connection_t *transport = c->conn.connection;

    ngx_http_auth_ldap_ssl_callback callback;
    if (c->server->ssl_check_cert) {

      /*
       * This server's own store, hung on this connection: the SSL context is
       * shared by the whole configuration, so anything put into its store
       * would be trusted by every other server in it as well.
       */
#if OPENSSL_VERSION_NUMBER >= 0x10002000
      if (SSL_set1_verify_cert_store(transport->ssl->connection,
                                     c->server->ssl_store) != 1)
      {
        ngx_log_error(NGX_LOG_ERR, c->log, 0,
          "http_auth_ldap: the trust store of the server could not be put on "
          "the connection");
        ngx_http_auth_ldap_close_connection(c);
        return;
      }
#endif

      // use validating version of next function
      callback = &ngx_http_auth_ldap_ssl_handshake_validating_handler;
    } else {
      // use non-validating version of next function
      callback = &ngx_http_auth_ldap_ssl_handshake_non_validating_handler;
    }

    rc = ngx_ssl_handshake(transport);
    if (rc == NGX_AGAIN) {
        transport->ssl->handler = callback;
        return;
    }

    (*callback)(transport);
    return;
}
#endif

static void
ngx_http_auth_ldap_connect_handler(ngx_event_t *wev)
{
    ngx_connection_t *conn;
    ngx_http_auth_ldap_connection_t *c;
    int keepalive;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, wev->log, 0, "http_auth_ldap: Connect handler");

    conn = wev->data;
    c = conn->data;

    if (ngx_handle_write_event(wev, 0) != NGX_OK) {
        ngx_http_auth_ldap_close_connection(c);
        return;
    }

    keepalive = 1;
    if (setsockopt(conn->fd, SOL_SOCKET, SO_KEEPALIVE, (const void *) &keepalive, sizeof(int)) == -1)
    {
        ngx_log_error(NGX_LOG_ALERT, c->log, ngx_socket_errno, "http_auth_ldap: setsockopt(SO_KEEPALIVE) failed");
    }

#if (NGX_OPENSSL)
    if (ngx_strcmp(c->server->ludpp->lud_scheme, "ldaps") == 0) {
        ngx_http_auth_ldap_ssl_handshake(c);
        return;
    }
#endif

    ngx_http_auth_ldap_connection_established(c);
}

static void
ngx_http_auth_ldap_read_handler(ngx_event_t *rev)
{
    ngx_connection_t *conn;
    ngx_http_auth_ldap_connection_t *c;
    ngx_int_t rc;
    struct timeval timeout = {0, 0};
    LDAPMessage *result;
    int error_code;
    char *error_msg;
    char *dn;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, rev->log, 0, "http_auth_ldap: Read handler");

    conn = rev->data;
    c = conn->data;

    if (c->ld == NULL) {
        ngx_log_error(NGX_LOG_ERR, c->log, 0, "http_auth_ldap: Could not connect");
        ngx_http_auth_ldap_close_connection(c);
        return;
    }

    if (rev->timedout) {
        ngx_log_error(NGX_LOG_ERR, c->log, NGX_ETIMEDOUT, "http_auth_ldap: Request timed out (state=%d)", c->state);
        conn->timedout = 1;
        ngx_http_auth_ldap_close_connection(c);
        return;
    }

    c->log->action = "reading response from LDAP";

    for (;;) {
        rc = ldap_result(c->ld, LDAP_RES_ANY, 0, &timeout, &result);
        if (rc < 0) {
            ngx_log_error(NGX_LOG_ERR, c->log, 0, "http_auth_ldap: ldap_result() failed (%d: %s)",
                rc, ldap_err2string(rc));
            ngx_http_auth_ldap_close_connection(c);

            // if LDAP_SERVER_DOWN (usually timeouts or server disconnects)
            if (rc == LDAP_SERVER_DOWN && \
                c->down_retries < c->server->max_down_retries) { 
                /** 
                    update counter (this is always reset in 
                    ngx_http_auth_ldap_connect() for a successful ldap 
                    connection  
                **/
                c->down_retries++;
                ngx_log_error(NGX_LOG_ERR, c->log, 0, "http_auth_ldap: LDAP_SERVER_DOWN: retry count: %d",
                    c->down_retries);
                /*
                 * rev belongs to the nginx connection that closing has just
                 * given back, so the handler cannot be called with it: it
                 * reads the LDAP connection out of the event and would find
                 * whatever the free list left there.  The reconnect is
                 * already armed, and this brings it forward.
                 */
                c->state = STATE_DISCONNECTED;
                ngx_http_auth_ldap_schedule_reconnect(c, 1);
                return;
            } 

            return;
        }
        if (rc == 0) {
            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: ldap_result() -> rc=0");
            break;
        }
        ngx_log_debug3(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: ldap_result() -> rc=%d, msgid=%d, msgtype=%d",
            rc, ldap_msgid(result), ldap_msgtype(result));

        if (ldap_msgid(result) != c->msgid) {
            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: Message with unknown ID received, ignoring.");
            ldap_msgfree(result);
            continue;
        }

        rc = ldap_parse_result(c->ld, result, &error_code, NULL, &error_msg, NULL, NULL, 0);
        if (rc == LDAP_NO_RESULTS_RETURNED) {
            error_code = LDAP_NO_RESULTS_RETURNED;
            error_msg = NULL;
        } else if (rc != LDAP_SUCCESS) {
            ngx_log_error(NGX_LOG_ERR, c->log, 0, "http_auth_ldap: ldap_parse_result() failed (%d: %s)",
                rc, ldap_err2string(rc));
            ldap_msgfree(result);
            ngx_http_auth_ldap_close_connection(c);
            return;
        }

        switch (c->state) {
            case STATE_INITIAL_BINDING:
                if (ldap_msgtype(result) != LDAP_RES_BIND) {
                    break;
                }
                ngx_del_timer(conn->read);
                if (error_code == LDAP_SUCCESS) {
                    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: Initial bind successful");
                    c->state = STATE_READY;
                    ngx_http_auth_ldap_return_connection(c);
                } else {
                    ngx_log_error(NGX_LOG_ERR, c->log, 0, "http_auth_ldap: Initial bind failed (%d: %s [%s])",
                        error_code, ldap_err2string(error_code), error_msg ? error_msg : "-");
                    ldap_memfree(error_msg);
                    ldap_msgfree(result);
                    ngx_http_auth_ldap_close_connection(c);
                    return;
                }
                break;

            /*
             * The connection is idle again as soon as the answer is in, and
             * says so before the request is woken: the request may send its
             * next operation from in there, or give the connection back.
             */
            case STATE_BINDING:
                if (ldap_msgtype(result) != LDAP_RES_BIND) {
                    break;
                }
                ngx_log_debug3(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: Received bind response (%d: %s [%s])",
                    error_code, ldap_err2string(error_code), error_msg ? error_msg : "-");
                c->state = STATE_READY;
                ngx_http_auth_ldap_reply_connection(c, error_code, error_msg);
                break;

            case STATE_SEARCHING:
                if (ldap_msgtype(result) == LDAP_RES_SEARCH_ENTRY) {
                    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: Received a search entry");
                    if (c->rctx->dn.data == NULL) {
                        dn = ldap_get_dn(c->ld, result);
                        if (dn != NULL) {
                            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: Found entry with DN \"%s\"", dn);
                            c->rctx->dn.len = ngx_strlen(dn);
                            c->rctx->dn.data = (u_char *) ngx_palloc(c->rctx->r->pool, c->rctx->dn.len + 1);
                            ngx_memcpy(c->rctx->dn.data, dn, c->rctx->dn.len + 1);
                            ldap_memfree(dn);

                            /*
                             * Read the asked-for attributes from this same
                             * entry, the first value of each, for
                             * $ldap_attr_<name>.  An attribute the entry does
                             * not carry becomes the empty string, so the
                             * variable is always there once the user was
                             * found.  Only from the search for the user: a
                             * group search goes over the same connection,
                             * asks for no attribute, and its entry put
                             * empty values in the place of the user's.
                             */
                            if (c->rctx->server->user_attributes != NULL
                                && c->rctx->phase == PHASE_SEARCH)
                            {
                                ngx_http_request_t *r = c->rctx->r;
                                ngx_uint_t  na = c->rctx->server->user_attributes->nelts;
                                ngx_str_t  *an = c->rctx->server->user_attributes->elts;
                                ngx_uint_t  k;

                                c->rctx->attrs = ngx_array_create(r->pool, na,
                                    sizeof(ngx_http_auth_ldap_attr_t));
                                for (k = 0; c->rctx->attrs != NULL && k < na; k++) {
                                    struct berval **vals =
                                        ldap_get_values_len(c->ld, result,
                                            (char *) an[k].data);
                                    ngx_http_auth_ldap_attr_t *pair =
                                        ngx_array_push(c->rctx->attrs);

                                    if (pair == NULL) {
                                        if (vals != NULL) {
                                            ldap_value_free_len(vals);
                                        }
                                        break;
                                    }
                                    pair->name = an[k];
                                    ngx_str_set(&pair->value, "");
                                    if (vals != NULL && vals[0] != NULL) {
                                        pair->value.data = ngx_pnalloc(r->pool,
                                            vals[0]->bv_len + 1);
                                        if (pair->value.data != NULL) {
                                            ngx_memcpy(pair->value.data,
                                                vals[0]->bv_val, vals[0]->bv_len);
                                            pair->value.data[vals[0]->bv_len] = '\0';
                                            pair->value.len = vals[0]->bv_len;
                                        }
                                    }
                                    if (vals != NULL) {
                                        ldap_value_free_len(vals);
                                    }
                                }
                            }
                        }
                    }
                } else if (ldap_msgtype(result) == LDAP_RES_SEARCH_RESULT) {
                    ngx_log_debug3(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: Received search result (%d: %s [%s])",
                        error_code, ldap_err2string(error_code), error_msg ? error_msg : "-");
                    c->state = STATE_READY;
                    ngx_http_auth_ldap_reply_connection(c, error_code, error_msg);
                }
                break;

            case STATE_COMPARING:
                if (ldap_msgtype(result) != LDAP_RES_COMPARE) {
                    break;
                }
                ngx_log_debug3(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: Received comparison result (%d: %s [%s])",
                    error_code, ldap_err2string(error_code), error_msg ? error_msg : "-");
                c->state = STATE_READY;
                ngx_http_auth_ldap_reply_connection(c, error_code, error_msg);
                break;

            default:
                break;
        }

        ldap_memfree(error_msg);
        ldap_msgfree(result);

        /*
         * The request that was woken may have given this connection back in
         * a state that closes it, and with it the event this handler runs
         * for.
         */
        if (c->ld == NULL) {
            return;
        }
    }

    if (ngx_handle_read_event(rev, 0) != NGX_OK) {
        ngx_http_auth_ldap_close_connection(c);
        return;
    }
}

/*
 * What a name answered, for this attempt.  The handler is where the connect
 * carries on, so that the worker is not held while the answer is waited
 * for.  A failure waits out reconnect_timeout like any other.
 */
static void
ngx_http_auth_ldap_resolve_handler(ngx_resolver_ctx_t *rctx)
{
    ngx_http_auth_ldap_connection_t *c = rctx->data;
    ngx_uint_t                       i;
    socklen_t                        socklen;

    if (rctx->state) {
        ngx_log_error(NGX_LOG_ERR, c->log, 0,
            "http_auth_ldap: \"%V\" could not be resolved: %s", &rctx->name,
            ngx_resolver_strerror(rctx->state));
        ngx_resolve_name_done(rctx);
        c->state = STATE_DISCONNECTED;
        ngx_http_auth_ldap_schedule_reconnect(c, c->server->reconnect_timeout);
        return;
    }

    i = ngx_random() % rctx->naddrs;
    socklen = rctx->addrs[i].socklen;

    if (socklen > (socklen_t) sizeof(ngx_sockaddr_t)) {
        socklen = (socklen_t) sizeof(ngx_sockaddr_t);
    }

    ngx_memcpy(&c->resolved_sockaddr, rctx->addrs[i].sockaddr, socklen);
    ngx_resolve_name_done(rctx);

    /* the answer carries no port, and the url is where the port is */
    ngx_inet_set_port(&c->resolved_sockaddr.sockaddr,
        (in_port_t) c->server->ludpp->lud_port);

    c->resolved_addr.sockaddr = &c->resolved_sockaddr.sockaddr;
    c->resolved_addr.socklen = socklen;
    c->resolved_addr.name.data = c->resolved_name;
    c->resolved_addr.name.len = ngx_sock_ntop(&c->resolved_sockaddr.sockaddr,
        socklen, c->resolved_name, NGX_SOCKADDR_STRLEN, 1);
    c->resolved = 1;

    ngx_http_auth_ldap_connect(c);
}

static void
ngx_http_auth_ldap_connect(ngx_http_auth_ldap_connection_t *c)
{
    ngx_peer_connection_t *pconn;
    ngx_connection_t *conn;
    ngx_addr_t *addr;
    ngx_int_t rc;

    /*
     * A name is asked before every connection, so an answer that changed is
     * taken up without a reload.  Without a resolver there is nothing to ask
     * and the addresses the configuration resolved are used, as before.
     */
    if (c->server->resolve && c->server->resolver != NULL && !c->resolved) {
        ngx_resolver_ctx_t *rctx, temp;

        temp.name = c->server->parsed_url.url;

        rctx = ngx_resolve_start(c->server->resolver, &temp);
        if (rctx == NULL || rctx == NGX_NO_RESOLVER) {
            ngx_log_error(NGX_LOG_ERR, c->log, 0,
                "http_auth_ldap: \"%V\" cannot be asked of a nameserver",
                &c->server->parsed_url.url);
            ngx_http_auth_ldap_schedule_reconnect(c, c->server->reconnect_timeout);
            return;
        }

        rctx->name = c->server->parsed_url.url;
        rctx->handler = ngx_http_auth_ldap_resolve_handler;
        rctx->data = c;
        rctx->timeout = c->server->resolver_timeout;
        /* a question still open does not hold a worker that is leaving */
        rctx->cancelable = 1;

        c->state = STATE_RESOLVING;

        if (ngx_resolve_name(rctx) != NGX_OK) {
            ngx_log_error(NGX_LOG_ERR, c->log, 0,
                "http_auth_ldap: \"%V\" could not be asked of a nameserver",
                &c->server->parsed_url.url);
            c->state = STATE_DISCONNECTED;
            ngx_http_auth_ldap_schedule_reconnect(c, c->server->reconnect_timeout);
        }

        return;
    }

    if (c->resolved) {
        addr = &c->resolved_addr;
        c->resolved = 0;
    } else {
        if (c->server->parsed_url.naddrs == 0) {
            /* a name that was never resolved and nothing to ask with */
            ngx_log_error(NGX_LOG_ERR, c->log, 0,
                "http_auth_ldap: no address is known for \"%V\"",
                &c->server->parsed_url.url);
            ngx_http_auth_ldap_schedule_reconnect(c, c->server->reconnect_timeout);
            return;
        }

        addr = &c->server->parsed_url.addrs[ngx_random() % c->server->parsed_url.naddrs];
    }

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: Connecting to LDAP server \"%V\".",
        &addr->name);

    pconn = &c->conn;
    pconn->sockaddr = addr->sockaddr;
    pconn->socklen = addr->socklen;
    pconn->name = &addr->name;
    pconn->get = ngx_event_get_peer;
    pconn->log = c->log;
    pconn->log_error = NGX_ERROR_ERR;

    rc = ngx_event_connect_peer(pconn);
    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: ngx_event_connect_peer() -> %d.", rc);
    if (rc == NGX_ERROR || rc == NGX_BUSY || rc == NGX_DECLINED) {
        ngx_log_error(NGX_LOG_ERR, c->log, 0, "http_auth_ldap: Unable to connect to LDAP server \"%V\".",
            &addr->name);
        ngx_http_auth_ldap_schedule_reconnect(c, c->server->reconnect_timeout);
        return;
    }

    conn = pconn->connection;
    conn->data = c;

    /*
     * The timers of the connect and of the first bind run out in a while,
     * but a worker that is leaving need not wait for them: what is half
     * made is closed with the rest in the exit handler.  nginx clears the
     * flags when it hands the connection out again.
     */
    conn->read->cancelable = 1;
    conn->write->cancelable = 1;
#if (NGX_OPENSSL)
    conn->pool = c->pool;
#endif
    conn->write->handler = ngx_http_auth_ldap_connect_handler;
    conn->read->handler = ngx_http_auth_ldap_read_handler;
    ngx_add_timer(conn->read, c->server->connect_timeout);
    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0, "http_auth_ldap: connect_timeout=%d.", c->server->connect_timeout);

    c->down_retries = 0;
    c->state = STATE_CONNECTING;

    /*
     * NGX_OK means the connection is already established: ngx_event_connect_peer()
     * registers a write event only when the connect is still in flight, so the
     * handler installed above would never run and the connection would stay in
     * STATE_CONNECTING for good.  Every request would then queue up behind a
     * connection that never becomes free and time out.
     */
    if (rc == NGX_OK) {
        ngx_http_auth_ldap_connect_handler(conn->write);
    }
}

static void
ngx_http_auth_ldap_connection_cleanup(void *data)
{
    ngx_http_auth_ldap_close_connection((ngx_http_auth_ldap_connection_t *) data);
}

static void
ngx_http_auth_ldap_reconnect_handler(ngx_event_t *ev)
{
    ngx_connection_t *conn = ev->data;
    ngx_http_auth_ldap_connection_t *c = conn->data;

    if (ngx_exiting || ngx_terminate) {
        return;
    }

    ngx_http_auth_ldap_connect(c);
}

static ngx_int_t
ngx_http_auth_ldap_init_connections(ngx_cycle_t *cycle)
{
    ngx_http_auth_ldap_connection_t *c, **cp;
    ngx_http_auth_ldap_main_conf_t *halmcf;
    ngx_http_auth_ldap_server_t *server;
    ngx_pool_cleanup_t *cleanup;
    ngx_connection_t *dummy_conn;
    ngx_uint_t i, j;
    int option;

    halmcf = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_auth_ldap_module);
    if (halmcf == NULL || halmcf->servers == NULL) {
	return NGX_OK;
    }

    option = LDAP_VERSION3;
    ldap_set_option(NULL, LDAP_OPT_PROTOCOL_VERSION, &option);

    for (i = 0; i < halmcf->servers->nelts; i++) {
        server = &((ngx_http_auth_ldap_server_t *) halmcf->servers->elts)[i];
        ngx_queue_init(&server->free_connections);
        ngx_queue_init(&server->waiting_requests);
        if (server->connections <= 1) {
            server->connections = 1;
        }

        server->conns = ngx_array_create(cycle->pool, server->connections,
            sizeof(ngx_http_auth_ldap_connection_t *));
        if (server->conns == NULL) {
            return NGX_ERROR;
        }

        for (j = 0; j < server->connections; j++) {
            c = ngx_pcalloc(cycle->pool, sizeof(ngx_http_auth_ldap_connection_t));
            cleanup = ngx_pool_cleanup_add(cycle->pool, 0);
            dummy_conn = ngx_pcalloc(cycle->pool, sizeof(ngx_connection_t));
            if (c == NULL || cleanup == NULL || dummy_conn == NULL) {
                return NGX_ERROR;
            }

            cleanup->handler = &ngx_http_auth_ldap_connection_cleanup;
            cleanup->data = c;

            c->log = cycle->log;
            c->server = server;
            c->state = STATE_DISCONNECTED;

            /* Various debug logging around timer management assume that the field
               'data' in ngx_event_t is a pointer to ngx_connection_t, therefore we
               have a dummy such structure around so that it does not crash etc. */
            dummy_conn->data = c;
            c->reconnect_event.log = c->log;
            c->reconnect_event.data = dummy_conn;
            c->reconnect_event.handler = ngx_http_auth_ldap_reconnect_handler;
            c->reconnect_event.cancelable = 1;

#if (NGX_OPENSSL)
            c->pool = cycle->pool;
            c->ssl = &halmcf->ssl;
#endif

            cp = ngx_array_push(server->conns);
            if (cp == NULL) {
                return NGX_ERROR;
            }
            *cp = c;

            ngx_http_auth_ldap_connect(c);
        }
    }

    return NGX_OK;
}



/*** Per-request authentication processing ***/

/*
 * Build the WWW-Authenticate value from the realm the configuration gave,
 * which may hold variables and is evaluated per request.  A quote or a
 * backslash in it is escaped, so a realm that carries one cannot break out
 * of the quoted string the header is.
 */
static ngx_int_t
ngx_http_auth_ldap_build_realm(ngx_http_request_t *r, ngx_str_t *value,
    ngx_str_t *out)
{
    size_t   i, extra = 0;
    u_char  *p, c;

    for (i = 0; i < value->len; i++) {
        if (value->data[i] == '"' || value->data[i] == '\\') {
            extra++;
        }
    }

    p = ngx_pnalloc(r->pool, sizeof("Basic realm=\"\"") - 1 + value->len + extra);
    if (p == NULL) {
        return NGX_ERROR;
    }

    out->data = p;
    p = ngx_cpymem(p, "Basic realm=\"", sizeof("Basic realm=\"") - 1);
    for (i = 0; i < value->len; i++) {
        c = value->data[i];
        if (c == '"' || c == '\\') {
            *p++ = '\\';
        }
        *p++ = c;
    }
    *p++ = '"';
    out->len = p - out->data;

    return NGX_OK;
}

/**
 * Respond with "401 Unauthorized" and the WWW-Authenticate header
 */
static ngx_int_t
ngx_http_auth_ldap_set_realm(ngx_http_request_t *r, ngx_str_t *realm)
{
    r->headers_out.www_authenticate = ngx_list_push(&r->headers_out.headers);
    if (r->headers_out.www_authenticate == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    r->headers_out.www_authenticate->hash = 1;
    r->headers_out.www_authenticate->next = NULL;
    r->headers_out.www_authenticate->key.len = sizeof("WWW-Authenticate") - 1;
    r->headers_out.www_authenticate->key.data = (u_char *) "WWW-Authenticate";
    r->headers_out.www_authenticate->value = *realm;

    return NGX_HTTP_UNAUTHORIZED;
}

/*
 * The authentication as a whole ran out of time.  The timer this belongs
 * to lives in the request pool, so the cleanup below deletes it if the
 * request is finalized first.
 */
static void
ngx_http_auth_ldap_request_timer_handler(ngx_event_t *ev)
{
    ngx_http_auth_ldap_ctx_t *ctx = ev->data;
    ngx_http_request_t *r = ctx->r;

    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
        "http_auth_ldap: Authentication timed out");

    if (ctx->c != NULL) {
        ngx_http_auth_ldap_return_connection(ctx->c);
    }

    if (!ngx_queue_empty(&ctx->queue)) {
        ngx_queue_remove(&ctx->queue);
        ngx_queue_init(&ctx->queue);
    }

    /*
     * The timer fires for a directory that is slow as well as for one that
     * will never answer at all: a certificate this module refuses, a name
     * that resolves to an address nothing listens on.  From in here the two
     * cannot be told apart, and the second kind is what the gates actually
     * produce, so the answer stays the 500 this module has always given for
     * "cannot decide" rather than claiming a gateway timeout.
     */
    ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
}

/*
 * Runs when the request pool is destroyed, a client that goes away in the
 * middle of an authentication included.  Without it the connection the
 * request holds is never given back, and the queue node the ctx carries
 * stays linked into the server's waiting_requests while the memory behind
 * it is gone: the next return_connection() walks into it and wakes a
 * request that no longer exists.
 */
static void
ngx_http_auth_ldap_request_cleanup(void *data)
{
    ngx_http_auth_ldap_ctx_t *ctx = data;

    if (ctx->timer.timer_set) {
        ngx_del_timer(&ctx->timer);
    }

    if (ctx->c != NULL) {
        ngx_http_auth_ldap_return_connection(ctx->c);
    }

    if (!ngx_queue_empty(&ctx->queue)) {
        ngx_queue_remove(&ctx->queue);
        ngx_queue_init(&ctx->queue);
    }
}

/**
 * LDAP Authentication handler
 */
static ngx_int_t
ngx_http_auth_ldap_handler(ngx_http_request_t *r)
{
    ngx_http_auth_ldap_loc_conf_t *alcf;
    ngx_http_auth_ldap_ctx_t *ctx;
    ngx_pool_cleanup_t *cleanup;
    ngx_str_t realm;
    int rc;

    alcf = ngx_http_get_module_loc_conf(r, ngx_http_auth_ldap_module);
    if (alcf->realm == NULL) {
        return NGX_DECLINED;
    }

    ctx = ngx_http_get_module_ctx(r, ngx_http_auth_ldap_module);

    /*
     * The realm is evaluated once, when the request is first seen, and kept
     * on its context: the handler is re-entered while the directory is
     * asked, and a variable in the realm must not be read again each time.
     * A realm of "off" or one that comes out empty turns the check off for
     * this request.
     */
    if (ctx != NULL) {
        realm = ctx->realm;
    } else {
        ngx_str_t realm_value;

        if (ngx_http_complex_value(r, alcf->realm, &realm_value) != NGX_OK) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
        if (realm_value.len == 0 ||
            (realm_value.len == 3
             && ngx_strncasecmp(realm_value.data, (u_char *) "off", 3) == 0))
        {
            return NGX_DECLINED;
        }
        if (ngx_http_auth_ldap_build_realm(r, &realm_value, &realm) != NGX_OK) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
    }

    if (alcf->servers == NULL || alcf->servers->nelts == 0) {
        /* No LDAP servers for the location. */
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "http_auth_ldap: \"auth_ldap\" requires "
                      "one or more \"auth_ldap_servers\" in the same location");
        return ngx_http_auth_ldap_set_realm(r, &realm);
    }

    if (ctx == NULL) {
        rc = ngx_http_auth_basic_user(r);
        if (rc == NGX_DECLINED) {
            return ngx_http_auth_ldap_set_realm(r, &realm);
        }
        if (rc == NGX_ERROR) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: Username is \"%V\"",
            &r->headers_in.user);
        if (r->headers_in.user.len == 0)
        {
            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: Username is empty");
            return ngx_http_auth_ldap_set_realm(r, &realm);
        }
        if (r->headers_in.passwd.len == 0)
        {
            ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: Password is empty");
            return ngx_http_auth_ldap_set_realm(r, &realm);
        }

        ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_auth_ldap_ctx_t));
        if (ctx == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
        ctx->r = r;
        ctx->realm = realm;
        /* Other fields have been initialized to zero/NULL */
        ctx->timer.handler = ngx_http_auth_ldap_request_timer_handler;
        ctx->timer.log = r->connection->log;
        ctx->timer.data = ctx;
        ngx_queue_init(&ctx->queue);
        ngx_http_set_ctx(r, ctx, ngx_http_auth_ldap_module);

        cleanup = ngx_pool_cleanup_add(r->pool, 0);
        if (cleanup == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
        cleanup->handler = ngx_http_auth_ldap_request_cleanup;
        cleanup->data = ctx;
    }

    rc = ngx_http_auth_ldap_authenticate(r, ctx, alcf);

    /*
     * NGX_ERROR out of an access phase handler ends the request with no
     * answer at all: nginx closes the connection on it.  Everything that
     * comes back as an error in here is this module not being able to
     * decide, which is a 500.  A directory whose certificate is refused
     * used to leave the request waiting for its timeout and then drop it.
     */
    if (rc == NGX_ERROR) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    return rc;
}

/**
 * Iteratively handle all phases of the authentication process, might be called many times
 */
static ngx_int_t
ngx_http_auth_ldap_authenticate(ngx_http_request_t *r, ngx_http_auth_ldap_ctx_t *ctx,
        ngx_http_auth_ldap_loc_conf_t *conf)
{
    ngx_int_t rc;
    ngx_uint_t i;
    ngx_http_auth_ldap_server_t *s;
    ngx_http_auth_ldap_cache_key_t foreign_key;

    if (r->connection->write->timedout) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "http_auth_ldap: Authentication timed out");
        if (ctx->c != NULL) {
            ngx_http_auth_ldap_return_connection(ctx->c);
        }

        if (!ngx_queue_empty(&ctx->queue)) {
            ngx_queue_remove(&ctx->queue);
            ngx_queue_init(&ctx->queue);
        }

        return NGX_ERROR;
    }

    /*
     * If we are not starting up a request (ctx->phase != PHASE_START) and we actually already
     * sent a request (ctx->iteration > 0) and didn't receive a reply yet (!ctx->replied) we
     * ask to be called again at a later time when we hopefully have received a reply.
     *
     * It is quite possible that we reach this if while not having sent a request yet (ctx->iteration == 0) -
     * this happens when we are trying to get an LDAP connection but all of them are busy right now.
     */
    if (ctx->iteration > 0 && !ctx->replied && ctx->phase != PHASE_START) {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: The LDAP operation did not finish yet");
        return NGX_AGAIN;
    }

    for (;;) {
        loop:
        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: Authentication loop (phase=%d, iteration=%d)",
            ctx->phase, ctx->iteration);

        switch (ctx->phase) {
            case PHASE_START:
                ctx->server = ((ngx_http_auth_ldap_server_t **) conf->servers->elts)[ctx->server_index];
                ctx->outcome = OUTCOME_UNCERTAIN;

                /*
                 * What a server before this one read belongs to that server:
                 * the attributes of the entry it found were handed on for a
                 * request this one let in.  Nothing a search left in the
                 * request is carried over to the next server.
                 */
                ngx_str_null(&ctx->dn);
                ctx->attrs = NULL;

                ngx_add_timer(&ctx->timer, ctx->server->request_timeout);
                ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: request_timeout=%d",ctx->server->request_timeout);


                /*
                 * The cache is read for every server of the location, since
                 * an outcome any of them holds is an outcome this request
                 * would reach.  Of all those lookups only the key of the
                 * server that is about to decide is kept, and it is the only
                 * key an outcome may later be written under.
                 */
                ctx->cache_key.bucket = NULL;
                if (ngx_http_auth_ldap_cache.buckets != NULL) {
                    /* from the server that is about to decide: one this
                       request has already been refused by has had its say */
                    for (i = ctx->server_index; i < conf->servers->nelts; i++) {
                        s = ((ngx_http_auth_ldap_server_t **) conf->servers->elts)[i];
                        rc = ngx_http_auth_ldap_check_cache(r, &ngx_http_auth_ldap_cache, s,
                            s == ctx->server ? &ctx->cache_key : &foreign_key);
                        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: Using cached outcome %d from server %d", rc, i);

                        /*
                         * An outcome of ALLOW decides for the whole list: a
                         * request that any server of it lets in is a request
                         * that is let in.  An outcome of DENY says nothing
                         * about the other servers, so it decides only for
                         * the one that is about to be asked -- taken for the
                         * list, the refusal of the first server would be the
                         * answer for all of them, and a request this very
                         * request just had refused would end the walk.
                         */
                        if (rc == OUTCOME_ALLOW) {
                            ctx->outcome = OUTCOME_CACHED_ALLOW;
                            ctx->phase = PHASE_NEXT;
                            goto loop;
                        }
                        if (rc == OUTCOME_DENY && s == ctx->server) {
                            ctx->outcome = OUTCOME_CACHED_DENY;
                            ctx->phase = PHASE_NEXT;
                            goto loop;
                        }
                    }
                }

                if (ctx->server->require_valid_user_dn.value.data != NULL) {
                    /* Construct user DN */
                    rc = ngx_http_auth_ldap_build_bind_dn(r, ctx, &ctx->user_dn);
                    if (rc == NGX_DECLINED) {
                        ctx->phase = PHASE_NEXT;
                        ctx->outcome = OUTCOME_DENY;
                        continue;
                    }
                    if (rc != NGX_OK) {
                        ngx_del_timer(&ctx->timer);
                        return NGX_ERROR;
                    }
                    ctx->phase = PHASE_CHECK_USER;
                    break;
                }

                ctx->phase = PHASE_SEARCH;
                ctx->iteration = 0;
                break;

            case PHASE_SEARCH:
                /* Search the directory to retrieve full user DN */
                rc = ngx_http_auth_ldap_search(r, ctx);
                if (rc == NGX_AGAIN) {
                    /* LDAP operation in progress, wait for the results */
                    return NGX_AGAIN;
                }
                if (rc != NGX_OK) {
                    /* Search failed, try next server */
                    ctx->phase = PHASE_NEXT;
                    break;
                }

                /* User DN has been found, check user next */
                ctx->phase = PHASE_CHECK_USER;
                break;

            case PHASE_CHECK_USER:
                ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: User DN is \"%V\"",
                    &ctx->user_dn);

                if (ctx->server->require_user != NULL) {
                    rc = ngx_http_auth_ldap_check_user(r, ctx);
                    if (rc != NGX_OK) {
                        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: Not ok", &ctx->user_dn);
                        /* User check failed, try next server */
                        ctx->phase = PHASE_NEXT;
                        break;
                    }
                }

                /* User not yet fully authenticated, check group next */
                if ((ctx->outcome == OUTCOME_UNCERTAIN) &&
                    (ctx->server->require_group != NULL)) {
                        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: Moving to group check", &ctx->user_dn);
                        ctx->phase = PHASE_CHECK_GROUP;
                        ctx->iteration = 0;
                        break;
                }

                /* No groups to validate, try binding next */
                ctx->phase = PHASE_CHECK_BIND;
                ctx->iteration = 0;
                break;

            case PHASE_CHECK_GROUP:
                ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: Checking group", &ctx->user_dn);
                rc = ngx_http_auth_ldap_check_group(r, ctx);
                if (rc == NGX_AGAIN) {
                    /* LDAP operation in progress, wait for the results */
                    return NGX_AGAIN;
                }
                if (rc != NGX_OK) {
                    /* Group check failed, try next server */
                    ctx->phase = PHASE_NEXT;
                    break;
                }

                /* Groups validated, try binding next */
                ctx->phase = PHASE_CHECK_BIND;
                ctx->iteration = 0;
                break;

            case PHASE_CHECK_BIND:
                if (ctx->outcome == OUTCOME_UNCERTAIN) {
                    /* If we're still uncertain when satisfy is 'any' and there
                     * is at least one require user/group rule, it means no
                     * rule has matched.
                     */
                    if ((ctx->server->satisfy_all == 0) && (
                            (ctx->server->require_user != NULL) ||
                            (ctx->server->require_group != NULL))){
                        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: no requirement satisfied");
                        ctx->outcome = OUTCOME_DENY;
                        ctx->phase = PHASE_NEXT;
                        /*rc = NGX_DECLINED;*/
                        break;
                    } else {
                        /* So far so good */
                        ctx->outcome = OUTCOME_ALLOW;
                    }
                }

                /* Initiate bind using the found DN and request password */
                rc = ngx_http_auth_ldap_check_bind(r, ctx);
                if (rc == NGX_AGAIN) {
                    /* LDAP operation in progress, wait for the result */
                    return NGX_AGAIN;
                }
                if (rc == NGX_ERROR) {
                    /* the bind did not happen, so there is nothing to undo
                       and nothing this server has decided */
                    ctx->phase = PHASE_NEXT;
                    break;
                }

                /* All steps done, finish the processing */
                ctx->phase = PHASE_REBIND;
                ctx->iteration = 0;
                break;

            case PHASE_REBIND:
                /* Initiate bind using the found DN and request password */
                rc = ngx_http_auth_ldap_recover_bind(r, ctx);
                if (rc == NGX_AGAIN) {
                    /* LDAP operation in progress, wait for the result */
                    return NGX_AGAIN;
                }

                /* All steps done, finish the processing */
                ctx->phase = PHASE_NEXT;
                break;

            case PHASE_NEXT:
                if (ctx->timer.timer_set) {
                    ngx_del_timer(&ctx->timer);
                }

                if (ctx->c != NULL) {
                    ngx_http_auth_ldap_return_connection(ctx->c);
                }

                if (ctx->cache_key.bucket != NULL &&
                    (ctx->outcome == OUTCOME_DENY || ctx->outcome == OUTCOME_ALLOW)) {
                    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: Caching outcome %d", ctx->outcome);
                    ngx_http_auth_ldap_update_cache(&ctx->cache_key, &ngx_http_auth_ldap_cache, ctx->outcome);
                }

                if (ctx->outcome == OUTCOME_ALLOW || ctx->outcome == OUTCOME_CACHED_ALLOW) {
                    return NGX_OK;
                }

                ctx->server_index++;
                if (ctx->server_index >= conf->servers->nelts) {
                    /*
                     * Every server has refused, so the request is denied.
                     * One line names the login that was refused, at the
                     * level a failed auth_basic logs at, so that a log watch
                     * such as fail2ban can act on it.  The password is never
                     * in it, and the login is made safe first.
                     */
                    ngx_str_t safe = ngx_http_auth_ldap_log_safe(r,
                        &r->headers_in.user);
                    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                        "http_auth_ldap: authentication denied for user "
                        "\"%V\"", &safe);
                    return ngx_http_auth_ldap_set_realm(r, &ctx->realm);
                }

                ctx->phase = PHASE_START;
                break;
        }
    }
}

/*
 * Build a search filter from a user_filter template by putting the login,
 * already escaped for a filter, in the place of every "$remote_user".  No
 * other variable is read: the one moving part is the login, and it is
 * escaped, so it cannot change the shape of the filter.
 */
static u_char *
ngx_http_auth_ldap_expand_user_filter(ngx_http_request_t *r, ngx_str_t *tmpl,
    ngx_str_t *user)
{
    static u_char  tok[] = "$remote_user";
    size_t         toklen = sizeof(tok) - 1;
    size_t         i, n = 0, len;
    u_char        *out, *p;

    for (i = 0; i + toklen <= tmpl->len; ) {
        if (ngx_strncmp(tmpl->data + i, tok, toklen) == 0) {
            n++;
            i += toklen;
        } else {
            i++;
        }
    }

    len = tmpl->len + n * user->len - n * toklen;
    out = ngx_pnalloc(r->pool, len + 1);
    if (out == NULL) {
        return NULL;
    }

    p = out;
    for (i = 0; i < tmpl->len; ) {
        if (i + toklen <= tmpl->len
            && ngx_strncmp(tmpl->data + i, tok, toklen) == 0)
        {
            p = ngx_cpymem(p, user->data, user->len);
            i += toklen;
        } else {
            *p++ = tmpl->data[i++];
        }
    }
    *p = '\0';

    return out;
}

static ngx_int_t
ngx_http_auth_ldap_search(ngx_http_request_t *r, ngx_http_auth_ldap_ctx_t *ctx)
{
    LDAPURLDesc *ludpp;
    u_char *filter;
    char *attrs[2];
    char **attrs_p;
    ngx_int_t rc;
    ngx_str_t user;

    /* On the first call, initiate the LDAP search operation */
    if (ctx->iteration == 0) {
        if (!ngx_http_auth_ldap_get_connection(ctx)) {
            return NGX_AGAIN;
        }

        ludpp = ctx->server->ludpp;

        if (ngx_http_auth_ldap_escape_filter(r, &r->headers_in.user, &user)
            != NGX_OK)
        {
            ctx->outcome = OUTCOME_ERROR;
            ngx_http_auth_ldap_return_connection(ctx->c);
            return NGX_ERROR;
        }

        if (ctx->server->user_filter.len > 0) {
            /*
             * A filter of the server's own, with the escaped login in the
             * place of every "$remote_user".  The url's attribute is not
             * used, so a login can be looked up by any of several of them.
             */
            filter = ngx_http_auth_ldap_expand_user_filter(r,
                &ctx->server->user_filter, &user);
        } else {
            filter = ngx_pcalloc(
                r->pool,
                (ludpp->lud_filter != NULL ? ngx_strlen(ludpp->lud_filter) : ngx_strlen("(objectClass=*)")) +
                ngx_strlen("(&(=))") + ngx_strlen(ludpp->lud_attrs[0]) + user.len + 1);
            if (filter != NULL) {
                ngx_sprintf(filter, "(&%s(%s=%V))%Z",
                        ludpp->lud_filter != NULL ? ludpp->lud_filter : "(objectClass=*)",
                        ludpp->lud_attrs[0], &user);
            }
        }
        if (filter == NULL) {
            ctx->outcome = OUTCOME_ERROR;
            ngx_http_auth_ldap_return_connection(ctx->c);
            return NGX_ERROR;
        }
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: Search filter is \"%s\"",
            (const char *) filter);

        /*
         * With user_attributes the search asks for those attributes, so the
         * entry it finds carries their values for $ldap_attr_<name>.
         * Without it the search reads no attribute at all, as it only ever
         * needed the DN.  The names come from the configuration and are
         * NUL-terminated.
         */
        if (ctx->server->user_attributes != NULL) {
            ngx_uint_t  na = ctx->server->user_attributes->nelts;
            ngx_str_t  *an = ctx->server->user_attributes->elts;
            ngx_uint_t  k;

            attrs_p = ngx_pnalloc(r->pool, (na + 1) * sizeof(char *));
            if (attrs_p == NULL) {
                ctx->outcome = OUTCOME_ERROR;
                ngx_http_auth_ldap_return_connection(ctx->c);
                return NGX_ERROR;
            }
            for (k = 0; k < na; k++) {
                attrs_p[k] = (char *) an[k].data;
            }
            attrs_p[na] = NULL;
        } else {
            attrs[0] = LDAP_NO_ATTRS;
            attrs[1] = NULL;
            attrs_p = attrs;
        }

        rc = ldap_search_ext(ctx->c->ld, ludpp->lud_dn, ludpp->lud_scope, (const char *) filter, attrs_p, 0, NULL, NULL, NULL, 0, &ctx->c->msgid);
        if (rc != LDAP_SUCCESS) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "http_auth_ldap: ldap_search_ext() failed (%d, %s)",
                rc, ldap_err2string(rc));
            ngx_http_auth_ldap_return_connection(ctx->c);
            return NGX_ERROR;
        }

        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: ldap_search_ext() -> msgid=%d",
            ctx->c->msgid);
        ctx->c->state = STATE_SEARCHING;
        ctx->iteration++;
        return NGX_AGAIN;
    }

    /* On the second call, handle the search results */
    if (ctx->error_code != LDAP_SUCCESS) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "http_auth_ldap: ldap_search_ext() request failed (%d: %s)",
            ctx->error_code, ldap_err2string(ctx->error_code));
        return NGX_ERROR;
    }

    if (ctx->dn.data == NULL) {
        ngx_str_t safe = ngx_http_auth_ldap_log_safe(r, &r->headers_in.user);
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
            "http_auth_ldap: no directory entry for user \"%V\" on server "
            "\"%V\"", &safe, &ctx->server->alias);
        return NGX_ERROR;
    } else {
        ctx->user_dn.len = ngx_strlen(ctx->dn.data);
        ctx->user_dn.data = (u_char *) ngx_palloc(ctx->r->pool, ctx->user_dn.len + 1);
        ngx_memcpy(ctx->user_dn.data, ctx->dn.data, ctx->user_dn.len + 1);
        ctx->dn.data = NULL;
        ctx->dn.len = 0;
    }

    return NGX_OK;
}

/*
 * The commas that separate relative names.  One with a backslash in front
 * of it is part of a value, which is why the count and the split below have
 * to read a name the same way: a count that took it for a separator would
 * accept a name the split then cuts in the middle of a value.
 */
static ngx_uint_t
ngx_http_auth_ldap_count_commas(ngx_str_t *s)
{
    u_char     *q;
    ngx_uint_t  commas = 0;

    for (q = s->data; q < s->data + s->len; q++) {
        if (*q == '\\') {
            q++;
            continue;
        }
        if (*q == ',') {
            commas++;
        }
    }

    return commas;
}



/*
 * Whether the last thing in a template is a variable.  Where it is, the
 * variable holds the tail of the name and the commas it brings are what the
 * configuration asked for; where it is not, it sits inside the name, and a
 * comma of its own would add a relative name nobody wrote.
 */
static ngx_flag_t
ngx_http_auth_ldap_ends_in_variable(ngx_str_t *s)
{
    u_char *q, *dollar = NULL;

    for (q = s->data; q < s->data + s->len; q++) {
        if (*q == '$') {
            dollar = q;
        }
    }

    if (dollar == NULL || dollar + 1 >= s->data + s->len) {
        return 0;
    }

    /*
     * One variable only.  With two of them the rule would take the looser
     * rule of the one at the end for the one in the middle, and a comma
     * from the middle one adds a relative name.
     */
    for (q = s->data; q < s->data + s->len; q++) {
        if (*q == '$' && q != dollar) {
            return 0;
        }
    }

    q = dollar + 1;

    if (*q == '{') {
        /* and the brace has to be the one that closes at the end */
        for (q++; q < s->data + s->len - 1; q++) {
            if (*q == '}') {
                return 0;
            }
        }

        return s->data[s->len - 1] == '}';
    }

    for (; q < s->data + s->len; q++) {
        if (!((*q >= 'a' && *q <= 'z') || (*q >= 'A' && *q <= 'Z')
              || (*q >= '0' && *q <= '9') || *q == '_'))
        {
            return 0;
        }
    }

    return 1;
}

/*
 * Whether a relative name is one value, written as text, that holds no null
 * byte.  Two values joined with a plus is a name the filter and the bind
 * cannot both mean; a value in the hexadecimal form a DN allows carries
 * bytes the written form does not show, a null among them, and libldap
 * hands the decoded bytes on.
 */
static ngx_int_t
ngx_http_auth_ldap_check_rdn(ngx_http_request_t *r, LDAPRDN rdn)
{
    ngx_str_t  val;
    LDAPAVA   *ava;

    if (rdn[1] != NULL) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
            "http_auth_ldap: a relative name holds more than one value, so "
            "it is refused");
        return NGX_DECLINED;
    }

    ava = rdn[0];

    if (ava->la_flags & LDAP_AVA_BINARY) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
            "http_auth_ldap: the value of \"%s\" is written as hexadecimal, "
            "so it is refused", ava->la_attr.bv_val);
        return NGX_DECLINED;
    }

    val.data = (u_char *) ava->la_value.bv_val;
    val.len = ava->la_value.bv_len;

    if (memchr(val.data, '\0', val.len) != NULL) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
            "http_auth_ldap: the value of \"%s\" carries a null byte, so it "
            "is refused", ava->la_attr.bv_val);
        return NGX_DECLINED;
    }

    return NGX_OK;
}

static ngx_int_t
ngx_http_auth_ldap_has_null(ngx_str_t *s)
{
    u_char *q;

    for (q = s->data; q < s->data + s->len; q++) {
        if (*q == '\0') {
            return 1;
        }
    }

    return 0;
}

/*
 * Whether this is an attribute description: a name, or a numeric object
 * identifier.  It goes into a filter as it stands, so anything else is
 * refused rather than escaped -- escaping it would only build a filter that
 * asserts on an attribute no entry has.
 */
static ngx_int_t
ngx_http_auth_ldap_check_attribute(u_char *name)
{
    u_char *q = name;

    if (*q >= '0' && *q <= '9') {
        for (; *q != '\0'; q++) {
            if ((*q < '0' || *q > '9') && *q != '.') {
                return NGX_ERROR;
            }
        }

        return NGX_OK;
    }

    if (!((*q >= 'a' && *q <= 'z') || (*q >= 'A' && *q <= 'Z'))) {
        return NGX_ERROR;
    }

    for (q++; *q != '\0'; q++) {
        if (!((*q >= 'a' && *q <= 'z') || (*q >= 'A' && *q <= 'Z')
              || (*q >= '0' && *q <= '9') || *q == '-'))
        {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}

/*
 * Read a group rule as the distinguished name it is: the attribute and value
 * of its first relative name, which become the assertion, and the rest,
 * which becomes the base the search runs under.  libldap unescapes the
 * value on the way, so a comma a backslash holds is a comma in the value and
 * not a separator -- cutting the string at the first comma instead asserted
 * on "cn=Admins\" and searched under "Global,...".
 *
 * The caller frees *dn with ldap_dnfree() and *base with ldap_memfree().
 * NGX_DECLINED is a value that was refused, not an error of ours.
 */
static ngx_int_t
ngx_http_auth_ldap_read_group(ngx_http_request_t *r,
    ngx_http_auth_ldap_group_rule_t *rule, ngx_str_t *val, LDAPDN *dn,
    char **base)
{
    LDAPAVA *ava;

    *dn = NULL;
    *base = NULL;

    if (ngx_http_auth_ldap_has_null(val)) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
            "http_auth_ldap: the group DN carries a null byte, so it is "
            "refused");
        return NGX_DECLINED;
    }

    if (rule->commas >= 0) {
        ngx_uint_t commas = ngx_http_auth_ldap_count_commas(val);

        if (rule->commas_min ? commas < (ngx_uint_t) rule->commas
                             : commas != (ngx_uint_t) rule->commas)
        {
            ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                "http_auth_ldap: the group DN \"%V\" is not shaped like its "
                "configuration, so it is refused", val);
            return NGX_DECLINED;
        }
    }

    if (ldap_str2dn((const char *) val->data, dn, LDAP_DN_FORMAT_LDAPV3)
        != LDAP_SUCCESS)
    {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
            "http_auth_ldap: the group \"%V\" is not a distinguished name, "
            "so it is refused", val);
        return NGX_DECLINED;
    }

    /* a relative name to assert on, and something left to search under */
    if (*dn == NULL || (*dn)[0] == NULL || (*dn)[1] == NULL) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
            "http_auth_ldap: the group \"%V\" has no base to search under, "
            "so it is refused", val);
        return NGX_DECLINED;
    }

    if (ngx_http_auth_ldap_check_rdn(r, (*dn)[0]) != NGX_OK) {
        return NGX_DECLINED;
    }

    ava = (*dn)[0][0];

    if (ngx_http_auth_ldap_check_attribute((u_char *) ava->la_attr.bv_val)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
            "http_auth_ldap: \"%s\" is not the name of an attribute, so the "
            "group is refused", ava->la_attr.bv_val);
        return NGX_DECLINED;
    }

    if (ldap_dn2str(&(*dn)[1], base, LDAP_DN_FORMAT_LDAPV3) != LDAP_SUCCESS) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
            "http_auth_ldap: the base of \"%V\" could not be written out",
            val);
        return NGX_ERROR;
    }

    return NGX_OK;
}

/*
 * The bind DN that require_valid_user_dn builds: read as the distinguished
 * name it is, held against the shape its template wrote, and handed back as
 * libldap writes it out again.  Counting commas alone was not enough -- a
 * login name with a plus in it builds a relative name with two values and
 * leaves the count where it was -- and what is bound is now what was read,
 * not the text it came from.
 */
static ngx_int_t
ngx_http_auth_ldap_build_bind_dn(ngx_http_request_t *r,
    ngx_http_auth_ldap_ctx_t *ctx, ngx_str_t *dn)
{
    ngx_str_t   value, built;
    LDAPDN      parsed;
    char       *written = NULL;
    ngx_uint_t  i;
    ngx_int_t   rc;

    if (ngx_http_complex_value(r, &ctx->server->require_valid_user_dn, &value)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    /*
     * libldap takes a DN as a C string, and what a complex value hands back
     * is not one: it is a length and a buffer the pool does not terminate.
     */
    built.len = value.len;
    built.data = ngx_pnalloc(r->pool, value.len + 1);
    if (built.data == NULL) {
        return NGX_ERROR;
    }
    ngx_memcpy(built.data, value.data, value.len);
    built.data[value.len] = '\0';

    if (ngx_http_auth_ldap_has_null(&built)) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
            "http_auth_ldap: the bind DN carries a null byte, so it is "
            "refused");
        return NGX_DECLINED;
    }

    if (ldap_str2dn((const char *) built.data, &parsed, LDAP_DN_FORMAT_LDAPV3)
            != LDAP_SUCCESS
        || parsed == NULL)
    {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
            "http_auth_ldap: the bind DN \"%V\" is not a distinguished name, "
            "so it is refused", &built);
        return NGX_DECLINED;
    }

    rc = NGX_OK;

    for (i = 0; parsed[i] != NULL; i++) {
        if (ngx_http_auth_ldap_check_rdn(r, parsed[i]) != NGX_OK) {
            rc = NGX_DECLINED;
            break;
        }
    }

    /*
     * As many relative names as the template wrote, counting the one the
     * commas separate from the rest.  A variable that ends the template may
     * bring more of them, because the tail of the name is then its own.
     */
    if (rc == NGX_OK && ctx->server->valid_user_dn_commas >= 0) {
        ngx_uint_t want = (ngx_uint_t) ctx->server->valid_user_dn_commas + 1;

        if (ctx->server->valid_user_dn_commas_min ? i < want : i != want) {
            ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                "http_auth_ldap: the bind DN \"%V\" is not shaped like its "
                "configuration, so it is refused", &built);
            rc = NGX_DECLINED;
        }
    }

    if (rc == NGX_OK
        && ldap_dn2str(parsed, &written, LDAP_DN_FORMAT_LDAPV3) != LDAP_SUCCESS)
    {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
            "http_auth_ldap: the bind DN \"%V\" could not be written out",
            &built);
        rc = NGX_ERROR;
    }

    ldap_dnfree(parsed);

    if (rc != NGX_OK) {
        return rc;
    }

    /* into the pool, because libldap's copy goes back right away */
    dn->len = ngx_strlen(written);
    dn->data = ngx_pnalloc(r->pool, dn->len + 1);
    if (dn->data == NULL) {
        ldap_memfree(written);
        return NGX_ERROR;
    }
    ngx_memcpy(dn->data, written, dn->len + 1);
    ldap_memfree(written);

    return NGX_OK;
}

static ngx_int_t
ngx_http_auth_ldap_check_user(ngx_http_request_t *r, ngx_http_auth_ldap_ctx_t *ctx)
{
    ngx_http_complex_value_t *values;
    ngx_uint_t i;

    values = ctx->server->require_user->elts;
    for (i = 0; i < ctx->server->require_user->nelts; i++) {
        ngx_str_t val;
        if (ngx_http_complex_value(r, &values[i], &val) != NGX_OK) {
            ctx->outcome = OUTCOME_ERROR;
            return NGX_ERROR;
        }

        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: Comparing user DN with \"%V\"", &val);
        if (val.len == ctx->user_dn.len && ngx_memcmp(val.data, ctx->user_dn.data, val.len) == 0) {
            if (ctx->server->satisfy_all == 0) {
                ctx->outcome = OUTCOME_ALLOW;
                return NGX_OK;
            }
        } else {
            if (ctx->server->satisfy_all == 1) {
                ctx->outcome = OUTCOME_DENY;
                return NGX_DECLINED;
            }
        }
    }

    return NGX_OK;
}

static ngx_int_t
ngx_http_auth_ldap_check_group(ngx_http_request_t *r, ngx_http_auth_ldap_ctx_t *ctx)
{
    ngx_http_auth_ldap_group_rule_t *rules, *rule;
    ngx_int_t rc;
    u_char *filter;
    ngx_str_t user_val, gr_val, gr_esc, group_dn;
    char *attrs[2];
    size_t for_filter;

    /* Handle result of the search started during previous call */
    if (ctx->iteration > 0) {
        /*
         * The entry this search found is taken out of the request as it is
         * read.  Left there, it was the entry the search for the next group
         * found as well, whether that one found any or not, and with
         * satisfy all the first of two groups was enough.
         */
        ctx->group_dn = ctx->dn;
        ngx_str_null(&ctx->dn);
        if (ctx->group_dn.data == NULL) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "http_auth_ldap: ldap_search_ext() returned NULL result");
            if (ctx->server->satisfy_all == 1) {
                ctx->outcome = OUTCOME_DENY;
                return NGX_DECLINED;
            }
        } else {
            if (ctx->error_code == LDAP_SUCCESS) {
                if (ctx->server->satisfy_all == 0) {
                    ctx->outcome = OUTCOME_ALLOW;
                    return NGX_OK;
                }
            } else if (ctx->error_code == LDAP_NO_RESULTS_RETURNED) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "http_auth_ldap: ldap_search_ext() request failed (%d: %s)",
                              ctx->error_code, ldap_err2string(ctx->error_code));
                if (ctx->server->satisfy_all == 1) {
                    ctx->outcome = OUTCOME_DENY;
                    return NGX_DECLINED;
                }
            } else {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "http_auth_ldap: ldap_search_ext() request failed (%d: %s)",
                    ctx->error_code, ldap_err2string(ctx->error_code));
                return NGX_ERROR;
            }
        }
    }

    /* Check next group */
    if (ctx->iteration >= ctx->server->require_group->nelts) {
        /* No more groups */
        return NGX_OK;
    }

    if (!ngx_http_auth_ldap_get_connection(ctx)) {
        return NGX_AGAIN;
    }

    ctx->replied = 0;
    ngx_str_t val;
    rules = ctx->server->require_group->elts;
    rule = &rules[ctx->iteration];
    if (ngx_http_complex_value(r, &rule->value, &val) != NGX_OK) {
        ctx->outcome = OUTCOME_ERROR;
        ngx_http_auth_ldap_return_connection(ctx->c);
        return NGX_ERROR;
    }

    char *gr;
    char *base = NULL;
    LDAPDN dn = NULL;
    LDAPAVA *ava;

    gr = ngx_pcalloc(r->pool, val.len + 1);
    if (gr == NULL) {
        ctx->outcome = OUTCOME_ERROR;
        ngx_http_auth_ldap_return_connection(ctx->c);
        return NGX_ERROR;
    }
    ngx_memcpy(gr, val.data, val.len);
    gr[val.len] = '\0';

    /* the copy is what is read: it is the one that ends in a null byte,
       which is how libldap takes it */
    group_dn.data = (u_char *) gr;
    group_dn.len = val.len;

    rc = ngx_http_auth_ldap_read_group(r, rule, &group_dn, &dn, &base);
    if (rc != NGX_OK) {
        ldap_memfree(base);
        ldap_dnfree(dn);
        ctx->outcome = OUTCOME_ERROR;
        ngx_http_auth_ldap_return_connection(ctx->c);
        return NGX_ERROR;
    }

    ava = dn[0][0];

    if (ngx_http_auth_ldap_escape_filter(r,
            ctx->server->group_attribute_dn == 1 ? &ctx->user_dn
                                                 : &r->headers_in.user,
            &user_val) != NGX_OK)
    {
        ldap_memfree(base);
        ldap_dnfree(dn);
        ctx->outcome = OUTCOME_ERROR;
        ngx_http_auth_ldap_return_connection(ctx->c);
        return NGX_ERROR;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: Search user in group \"%V\"", &val);

    if (ctx->server->group_attribute.data == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
            "http_auth_ldap: a require group rule needs group_attribute, "
            "which this server does not set");
        rc = !LDAP_SUCCESS;
    } else {
        /*
         * The first relative name of the group becomes the assertion.  Its
         * attribute is the configuration's and goes in as it stands, which
         * is why it has to be an attribute name; its value may come from a
         * variable and is escaped.  Both come out of the parsed name, so the
         * value is the value and not its written form: a comma a backslash
         * holds in the configuration is a comma in the value.
         */
        gr_val.data = (u_char *) ava->la_value.bv_val;
        gr_val.len = ava->la_value.bv_len;

        if (ngx_http_auth_ldap_escape_filter(r, &gr_val, &gr_esc) != NGX_OK) {
            ldap_memfree(base);
            ldap_dnfree(dn);
            ctx->outcome = OUTCOME_ERROR;
            ngx_http_auth_ldap_return_connection(ctx->c);
            return NGX_ERROR;
        }

        for_filter = ava->la_attr.bv_len + gr_esc.len + ctx->server->group_attribute.len +
            user_val.len + ngx_strlen("(&(=)(=))") + 1;
        filter = ngx_pcalloc(r->pool, for_filter);
        if (filter == NULL) {
            ldap_memfree(base);
            ldap_dnfree(dn);
            ctx->outcome = OUTCOME_ERROR;
            ngx_http_auth_ldap_return_connection(ctx->c);
            return NGX_ERROR;
        }

        ngx_sprintf(filter, "(&(%s=%V)(%s=%V))", ava->la_attr.bv_val, &gr_esc,
            ctx->server->group_attribute.data, &user_val);
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: Search group filter is \"%s\"", (const char *) filter);
        attrs[0] = LDAP_NO_ATTRS;
        attrs[1] = NULL;
        rc = ldap_search_ext(ctx->c->ld, base, LDAP_SCOPE_ONELEVEL, (const char *) filter, attrs, 0, NULL, NULL, NULL, 0, &ctx->c->msgid);
    }

    ldap_memfree(base);
    ldap_dnfree(dn);

    if (rc != LDAP_SUCCESS) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "http_auth_ldap: ldap_search_ext() failed (%d: %s)",
            rc, ldap_err2string(rc));
        ctx->outcome = OUTCOME_ERROR;
        ngx_http_auth_ldap_return_connection(ctx->c);
        return NGX_ERROR;
    }

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: ldap_search_ext() -> msgid=%d",
        ctx->c->msgid);
    ctx->c->state = STATE_SEARCHING;
    ctx->iteration++;
    return NGX_AGAIN;
}

/**
 * Initiate and handle a bind operation using the authentication parameters
 */
static ngx_int_t
ngx_http_auth_ldap_check_bind(ngx_http_request_t *r, ngx_http_auth_ldap_ctx_t *ctx)
{
    struct berval cred;
    ngx_int_t rc;

    /* On the first call, initiate the bind LDAP operation */
    if (ctx->iteration == 0) {
        if (!ngx_http_auth_ldap_get_connection(ctx)) {
            return NGX_AGAIN;
        }

        cred.bv_val = (char *) r->headers_in.passwd.data;
        cred.bv_len = r->headers_in.passwd.len;
        rc = ldap_sasl_bind(ctx->c->ld, (const char *) ctx->user_dn.data, LDAP_SASL_SIMPLE, &cred, NULL, NULL, &ctx->c->msgid);
        if (rc != LDAP_SUCCESS) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "http_auth_ldap: ldap_sasl_bind() failed (%d: %s)",
                rc, ldap_err2string(rc));
            ctx->outcome = OUTCOME_ERROR;
            ngx_http_auth_ldap_return_connection(ctx->c);
            return NGX_ERROR;
        }

        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: ldap_sasl_bind() -> msgid=%d",
            ctx->c->msgid);
        ctx->c->state = STATE_BINDING;
        ctx->c->bound_as_user = 1;
        ctx->iteration++;

        return NGX_AGAIN;
    }

    /* On the second call, process the operation result */
    if (ctx->error_code != LDAP_SUCCESS) {
        ngx_str_t safe = ngx_http_auth_ldap_log_safe(r, &r->headers_in.user);
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
            "http_auth_ldap: user bind failed for \"%V\" on server \"%V\" "
            "(%d: %s)", &safe, &ctx->server->alias,
            ctx->error_code, ldap_err2string(ctx->error_code));
        ctx->outcome = OUTCOME_DENY;
    } else {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: User bind successful");
        ctx->outcome = OUTCOME_ALLOW;
    }
    return NGX_OK;
}

static ngx_int_t
ngx_http_auth_ldap_recover_bind(ngx_http_request_t *r, ngx_http_auth_ldap_ctx_t *ctx)
{
    struct berval cred;
    ngx_int_t rc;

    /* On the first call, initiate the bind LDAP operation */
    if (ctx->iteration == 0) {
        if (!ngx_http_auth_ldap_get_connection(ctx)) {
            return NGX_AGAIN;
        }

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: Rebinding to binddn");
        cred.bv_val = (char *) ctx->server->bind_dn_passwd.data;
        cred.bv_len = ctx->server->bind_dn_passwd.len;
        rc = ldap_sasl_bind(ctx->c->ld, (const char *) ctx->server->bind_dn.data, LDAP_SASL_SIMPLE, &cred, NULL, NULL, &ctx->c->msgid);
        if (rc != LDAP_SUCCESS) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "http_auth_ldap: ldap_sasl_bind() failed (%d: %s)",
                rc, ldap_err2string(rc));
            ctx->outcome = OUTCOME_ERROR;
            ngx_http_auth_ldap_return_connection(ctx->c);
            return NGX_ERROR;
        }

        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: ldap_sasl_bind() -> msgid=%d",
            ctx->c->msgid);
        ctx->c->state = STATE_BINDING;
        ctx->iteration++;
        return NGX_AGAIN;
    }

    /* On the second call, process the operation result */
    if (ctx->error_code != LDAP_SUCCESS) {
        /* the connection stays marked, and is closed when it is given back */
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "http_auth_ldap: binddn bind failed (%d: %s)",
            ctx->error_code, ldap_err2string(ctx->error_code));
    } else {
        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "http_auth_ldap: binddn bind successful");
        if (ctx->c != NULL) {
            ctx->c->bound_as_user = 0;
        }
    }
    return NGX_OK;
}
