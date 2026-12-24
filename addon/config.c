/* The "filter xngin" line. */
#include <ctype.h>
#include <string.h>

#include <haproxy/api.h>
#include <haproxy/errors.h>
#include <haproxy/filters.h>
#include <haproxy/global.h>
#include <haproxy/log.h>
#include <haproxy/proxy.h>
#include <haproxy/sample.h>
#include <haproxy/tools.h>

#include "xngin.h"

#define LARGE_BUFFER    131072  /* for held bodies, unless "tune.bufsize.large" says */
#define POOL_CACHE      (4U << 20) /* "tune.memory.hot-size", per thread */

static void free_conf(struct xngin_conf *conf)
{
	struct xngin_var *var, *back;
	int i;

	list_for_each_entry_safe(var, back, &conf->vars, list) {
		LIST_DELETE(&var->list);
		lf_expr_deinit(&var->fmt);
		free(var->name);
		free(var);
	}
	if (conf->has_cache_key)
		lf_expr_deinit(&conf->cache_key);
	for (i = 0; i < conf->nb_steps; i++)
		xngin_group_put(conf->steps[i].grp);
	xngin_group_put(conf->res.grp);
	free((char *)conf->hdrs.include.p);
	free((char *)conf->hdrs.exclude.p);
	free(conf->types);
	free(conf->tls_deny);
	free(conf);
}

int xngin_conf_init(struct proxy *px, struct flt_conf *fconf)
{
	struct xngin_conf *conf = fconf->conf;
	char *err = NULL;
	int i, ok = xngin_group_init(conf->res.grp, &err);

	for (i = 0; ok && i < conf->nb_steps; i++)
		ok = xngin_group_init(conf->steps[i].grp, &err);
	if (!ok) {
		ha_alert("proxy '%s': xngin: %s\n", px->id, err);
		ha_free(&err);
		return -1;
	}
	fconf->flags |= FLT_CFG_FL_HTX;
	return 0;
}

void xngin_conf_deinit(struct proxy *px, struct flt_conf *fconf)
{
	if (fconf->conf)
		free_conf(fconf->conf);
	fconf->conf = NULL;
}

int xngin_conf_check(struct proxy *px, struct flt_conf *fconf)
{
	struct xngin_conf *conf = fconf->conf;
	struct flt_conf *other;
	char *err = NULL;
	int i, ok;

	if (px->mode != PR_MODE_HTTP) {
		ha_alert("proxy '%s': the xngin filter needs 'mode http'.\n", px->id);
		return 1;
	}
	list_for_each_entry(other, &px->filter_configs, list) {
		if (other != fconf && other->id == xngin_id && xngin_same_hold(other->conf, conf)) {
			ha_alert("proxy '%s': xngin: only one filter can hold requests or responses.\n", px->id);
			return 1;
		}
	}
	ok = xngin_group_check(conf->res.grp, &err);
	for (i = 0; ok && i < conf->nb_steps; i++)
		ok = xngin_group_check(conf->steps[i].grp, &err);
	if (ok && (conf->tls_inspect || conf->tls_deny))
		ok = xngin_tls_check(conf, &err);
	ok = ok && xngin_client_check(conf, &err) && xngin_vars_init(&err);
	if (!ok) {
		ha_alert("proxy '%s': xngin: %s.\n", px->id, err);
		ha_free(&err);
	}
	return !ok;
}

static int parse_fmt(struct proxy *px, const char *fmt, struct lf_expr *expr, char **err)
{
	int cap = 0;

	if (px->cap & PR_CAP_FE)
		cap |= SMP_VAL_FE_HRQ_HDR | SMP_VAL_FE_HRS_HDR;
	if (px->cap & PR_CAP_BE)
		cap |= SMP_VAL_BE_HRQ_HDR | SMP_VAL_BE_HRS_HDR;
	px->conf.args.ctx = ARGC_LOG;
	return parse_logformat_string(fmt, px, expr, LOG_OPT_NONE, cap, err);
}

static int parse_var(struct xngin_conf *conf, struct proxy *px, const char *name, const char *fmt,
                     char **err)
{
	struct xngin_var *var = calloc(1, sizeof(*var));

	if (!var || !(var->name = strdup(name))) {
		free(var);
		memprintf(err, "out of memory");
		return 0;
	}
	lf_expr_init(&var->fmt);
	LIST_APPEND(&conf->vars, &var->list);
	return parse_fmt(px, fmt, &var->fmt, err);
}

static int parse_timeout(const char *val, unsigned int *ms, char **err)
{
	if (!parse_time_err(val, ms, TIME_UNIT_MS) && *ms)
		return 1;
	memprintf(err, "invalid timeout '%s'", val);
	return 0;
}

static int parse_fail(const char *val, int *open)
{
	*open = strcmp(val, "open") == 0;
	return *open || strcmp(val, "close") == 0;
}

/* "<backend>[,<option>=<value>]..." */
static int parse_agent(struct xngin_step *st, struct proxy *px, const char *val, int response, char **err)
{
	char *copy = strdup(val), *rest = copy, *opt, *v;
	unsigned int rate;
	int ok;

	if (!copy)
		goto oom;
	opt = strsep(&rest, ",");
	if (!*opt) {
		memprintf(err, "'%s' names no backend", val);
		goto fail;
	}
	st->grp = xngin_group_get(opt, px);
	if (!st->grp)
		goto oom;
	while ((opt = strsep(&rest, ","))) {
		v = strchr(opt, '=');
		if (v)
			*v++ = 0;
		if (!v || !*v) {
			memprintf(err, "'%s' in '%s' expects '=' and a value", opt, val);
			goto fail;
		}
		if (strcmp(opt, "timeout") == 0) {
			if (!parse_timeout(v, &st->timeout, err))
				goto fail;
			st->own_timeout = 1;
			continue;
		}
		if (strcmp(opt, "fail") == 0)
			ok = st->own_fail = parse_fail(v, &st->fail_open);
		else if (strcmp(opt, "mode") == 0 && !response) {
			st->async = strcmp(v, "async") == 0;
			ok = st->async || strcmp(v, "blocking") == 0;
		}
		else if (strcmp(opt, "peers") == 0) {
			ok = 1;
			if (!xngin_group_add_peers(st->grp, v))
				goto oom;
		}
		else if (strcmp(opt, "control-rate") == 0) {
			rate = atoi(v);
			ok = rate > 0 && strspn(v, "0123456789") == strlen(v);
			if (ok && st->grp->control_rate && st->grp->control_rate != rate) {
				memprintf(err, "agents of '%s' have another 'control-rate' already", st->grp->name);
				goto fail;
			}
			st->grp->control_rate = rate;
		}
		else
			ok = 0;
		if (!ok) {
			memprintf(err, "unexpected '%s=%s' in '%s'", opt, v, val);
			goto fail;
		}
	}
	free(copy);
	return 1;
 oom:
	memprintf(err, "out of memory");
 fail:
	free(copy);
	return 0;
}

/* appends the entries of <val> to the comma separated <list>, in lower case */
static int add_list(const char **list, const char *key, const char *val, char **err)
{
	const char *old = *list;
	char *all = NULL, *p;

	if (!*val || *val == ',' || val[strlen(val) - 1] == ',' || strstr(val, ",,") || strpbrk(val, " \t")) {
		memprintf(err, "'%s' expects names separated by commas, without spaces", key);
		return 0;
	}
	memprintf(&all, "%s%s%s", old ? old : "", old ? "," : "", val);
	if (!all) {
		memprintf(err, "out of memory");
		return 0;
	}
	for (p = all; *p; p++)
		*p = tolower((unsigned char)*p);
	free((char *)old);
	*list = all;
	return 1;
}

static int one_of(const char *val, int *dst, const char *a, const char *b, const char *c)
{
	const char *const names[] = { a, b, c };
	int i;

	for (i = 0; i < 3; i++) {
		if (names[i] && strcmp(val, names[i]) == 0) {
			*dst = i;
			return 1;
		}
	}
	return 0;
}

/* what depends on several options, once all are known */
static int finish(struct xngin_conf *conf, unsigned int cache_size, char **err)
{
	struct xngin_step *st;
	int i;

	if (!conf->nb_steps) {
		memprintf(err, "'agent <backend>' is missing");
		return 0;
	}
	if (!conf->res.grp) {
		conf->res.grp = conf->steps[0].grp;
		conf->res.grp->refs++;
	}
	for (i = 0; i <= conf->nb_steps; i++) {
		st = i < conf->nb_steps ? &conf->steps[i] : &conf->res;
		if (!st->own_timeout)
			st->timeout = conf->timeout;
		if (!st->own_fail)
			st->fail_open = conf->fail_open;
	}
	if (conf->has_cache_key && (conf->nb_steps > 1 || conf->steps[0].async)) {
		/* it would let one agent answer for the others */
		memprintf(err, "'cache-key' needs a single 'agent', and one that is waited for");
		return 0;
	}
	if (cache_size && !conf->has_cache_key) {
		memprintf(err, "'cache-size' without 'cache-key'");
		return 0;
	}
	if (conf->has_cache_key)
		xngin_cache_room(cache_size ? cache_size : 1024 * 1024);
	conf->hdrs.include.n = conf->hdrs.include.p ? strlen(conf->hdrs.include.p) : 0;
	conf->hdrs.exclude.n = conf->hdrs.exclude.p ? strlen(conf->hdrs.exclude.p) : 0;
	if (conf->types && xstr_in_list(xstr2(conf->types, strlen(conf->types)), xstr2("*", 1)))
		ha_free(&conf->types);
	return 1;
}

/* filter xngin agent <backend>[,timeout=<time>][,fail=open|close]
 *                             [,mode=blocking|async][,peers=<backend>[+<backend>]...]
 *                             [,control-rate=<n>]   (repeatable: asked in this order)
 *              [response-agent <backend>[,<the same but mode>]...]
 *              [timeout <time>] [fail open|close]
 *              [header-include <names>] [header-exclude <names>]
 *              [head-oversize deny|pass|trim]
 *              [request-body hold|off] [request-body-max <size>]
 *              [request-oversize deny|pass]
 *              [response hold|tap|off] [response-body-max <size>]
 *              [response-oversize pass|fail] [response-types <types>]
 *              [response-range strip|pass|fail]
 *              [tls-inspect] [tls-deny <ja4s>] [tcp-inspect] [h2-inspect]
 *              [ja4h-inspect] [ja4h-h3-host]
 *              [cache-key <log-format>] [cache-size <size>]
 *              [var <name> <log-format>]...
 */
static int xngin_parse(char **args, int *cur_arg, struct proxy *px, struct flt_conf *fconf,
                       char **err, void *private)
{
	struct xngin_conf *conf = calloc(1, sizeof(*conf));
	unsigned int cache_size = 0;
	int i = *cur_arg + 1, choice, ok;
	const char *res;

	if (!conf) {
		memprintf(err, "out of memory");
		return -1;
	}
	LIST_INIT(&conf->vars);
	conf->px = px;
	conf->timeout = 1000;
	conf->req_max = 64 * 1024;
	conf->res_max = 1024 * 1024;

	for (; *args[i]; i++) {
		const char *key = args[i], *val = args[i + 1];

		int *flag = strcmp(key, "tls-inspect") == 0 ? &conf->tls_inspect :
		            strcmp(key, "tcp-inspect") == 0 ? &conf->tcp_inspect :
		            strcmp(key, "ja4h-inspect") == 0 ? &conf->ja4h_inspect :
		            strcmp(key, "ja4h-h3-host") == 0 ? &conf->ja4h_h3_host :
		            strcmp(key, "h2-inspect") == 0 ? &conf->h2_inspect : NULL;

		if (flag) {
			*flag = 1;
			continue;
		}
		if (strcmp(key, "var") == 0) {
			if (!*val || !*args[i + 2]) {
				memprintf(err, "'var' expects a name and a format");
				goto fail;
			}
			if (!parse_var(conf, px, val, args[i + 2], err)) {
				memprintf(err, "var '%s': %s", val, *err ? *err : "");
				goto fail;
			}
			i += 2;
			continue;
		}
		if (!*val) {
			memprintf(err, "'%s' expects a value", key);
			goto fail;
		}
		i++;
		ok = 1;
		if (strcmp(key, "agent") == 0) {
			if (conf->nb_steps == XNGIN_MAX_STEPS) {
				memprintf(err, "more than %d agents", XNGIN_MAX_STEPS);
				goto fail;
			}
			if (!parse_agent(&conf->steps[conf->nb_steps++], px, val, 0, err))
				goto fail;
		}
		else if (strcmp(key, "response-agent") == 0) {
			if (conf->res.grp) {
				memprintf(err, "more than one 'response-agent'");
				goto fail;
			}
			if (!parse_agent(&conf->res, px, val, 1, err))
				goto fail;
		}
		else if (strcmp(key, "timeout") == 0) {
			if (!parse_timeout(val, &conf->timeout, err))
				goto fail;
		}
		else if (strcmp(key, "fail") == 0)
			ok = parse_fail(val, &conf->fail_open);
		else if (strcmp(key, "header-include") == 0) {
			if (!add_list(&conf->hdrs.include.p, key, val, err))
				goto fail;
		}
		else if (strcmp(key, "header-exclude") == 0) {
			if (!add_list(&conf->hdrs.exclude.p, key, val, err))
				goto fail;
		}
		else if (strcmp(key, "response-types") == 0) {
			if (!add_list((const char **)&conf->types, key, val, err))
				goto fail;
		}
		else if (strcmp(key, "tls-deny") == 0) {
			if (!add_list((const char **)&conf->tls_deny, key, val, err))
				goto fail;
		}
		else if (strcmp(key, "head-oversize") == 0) {
			ok = one_of(val, &choice, "deny", "pass", "trim");
			if (ok)
				conf->head = choice;
		}
		else if (strcmp(key, "response-range") == 0) {
			ok = one_of(val, &choice, "strip", "pass", "fail");
			if (ok)
				conf->range = choice;
		}
		else if (strcmp(key, "request-body") == 0)
			ok = one_of(val, &conf->req_hold, "off", "hold", NULL);
		else if (strcmp(key, "request-oversize") == 0)
			ok = one_of(val, &conf->req_pass, "deny", "pass", NULL);
		else if (strcmp(key, "response") == 0) {
			ok = one_of(val, &choice, "off", "hold", "tap");
			if (ok) {
				conf->res_hold = choice == 1;
				conf->res_tap = choice == 2;
			}
		}
		else if (strcmp(key, "response-oversize") == 0)
			ok = one_of(val, &conf->oversize_fail, "pass", "fail", NULL);
		else if (strcmp(key, "request-body-max") == 0 || strcmp(key, "response-body-max") == 0 ||
		         strcmp(key, "cache-size") == 0) {
			unsigned int *max = *key == 'c' ? &cache_size :
			                    key[2] == 'q' ? &conf->req_max : &conf->res_max;

			res = parse_size_err(val, max);
			if (res || *max > 1024 * 1024 * 1024 || (*key == 'c' && !*max)) {
				memprintf(err, "invalid size '%s'", val);
				goto fail;
			}
		}
		else if (strcmp(key, "cache-key") == 0) {
			if (conf->has_cache_key) {
				memprintf(err, "more than one 'cache-key'");
				goto fail;
			}
			lf_expr_init(&conf->cache_key);
			conf->has_cache_key = 1;
			if (!parse_fmt(px, val, &conf->cache_key, err)) {
				memprintf(err, "'cache-key': %s", *err ? *err : "");
				goto fail;
			}
		}
		else
			ok = 0;
		if (!ok) {
			memprintf(err, "unexpected '%s %s'", key, val);
			goto fail;
		}
	}
	if (!finish(conf, cache_size, err))
		goto fail;
	if (conf->req_hold || conf->res_hold) {
		/* only bodies that are held, and what goes to the agents, ever use them */
		if (!global.tune.bufsize_large && global.tune.bufsize < LARGE_BUFFER)
			global.tune.bufsize_large = LARGE_BUFFER;
		/* HAProxy's own default keeps hardly any of them: each body would
		 * fault its memory in again
		 */
		if (!global.tune.pool_cache_size)
			global.tune.pool_cache_size = POOL_CACHE;
	}

	*cur_arg = i;
	fconf->id = xngin_id;
	fconf->ops = &xngin_ops;
	fconf->conf = conf;
	return 0;

 fail:
	free_conf(conf);
	return -1;
}

/* the bind lines have their SSL contexts only by now */
static int xngin_post_check(void)
{
	struct flt_conf *fconf;
	struct xngin_conf *conf;
	struct proxy *px;
	char *err = NULL;
	int ret = ERR_NONE;

	list_for_each_entry(px, &main_proxies, el) {
		list_for_each_entry(fconf, &px->filter_configs, list) {
			conf = fconf->conf;
			if (fconf->id != xngin_id || !(conf->tls_inspect || conf->tls_deny))
				continue;
			if (!xngin_tls_enable(conf, &err)) {
				ha_alert("proxy '%s': xngin: %s.\n", px->id, err);
				ha_free(&err);
				ret |= ERR_ALERT | ERR_FATAL;
			}
		}
	}
	return ret;
}

REGISTER_POST_CHECK(xngin_post_check);

static struct flt_kw_list xngin_kws = { "XNGIN", { }, {
	{ "xngin", xngin_parse, NULL },
	{ NULL, NULL, NULL },
}};

INITCALL1(STG_REGISTER, flt_register_keywords, &xngin_kws);
REGISTER_BUILD_OPTS("Built with the xngin filter (XNAP v2)");
