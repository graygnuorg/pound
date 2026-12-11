/*
 * Pound - the reverse-proxy load-balancer
 * Copyright (C) 2023-2026 Sergey Poznyakoff
 *
 * Pound is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * Pound is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with pound.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "pound.h"
#include "extern.h"

struct http_log_instr;

typedef void (*http_log_printer_fn) (struct stringbuf *sb,
				     struct http_log_instr *instr,
				     POUND_HTTP *phttp);

struct http_log_instr
{
  http_log_printer_fn prt;
  char *arg;
  void *data;
  size_t off;
  SLIST_ENTRY (http_log_instr) link;
};

typedef SLIST_HEAD(,http_log_instr) HTTP_LOG_HEAD;

struct http_log_prog
{
  char *name;
  HTTP_LOG_HEAD head;
};

typedef struct http_log_prog *HTTP_LOG_PROG;

struct http_log_parser
{
  struct http_log_prog *prog;
  char const *fmt;
  char const *cur;
  void (*logfn) (void *, int, char const *, int);
  void *logdata;
};

static void
http_log_parser_error (struct http_log_parser *parser, char const *text,
		       char const *err)
{
  parser->logfn (parser->logdata, 1, text, err - parser->fmt);
}

static void
http_log_parser_warning (struct http_log_parser *parser, char const *text,
			 char const *err)
{
  parser->logfn (parser->logdata, 0, text, err - parser->fmt);
}

static void
add_instr (HTTP_LOG_PROG prog, http_log_printer_fn prt,
	   void *data, size_t off,
	   const char *fmt, size_t fmtsize)
{
    struct http_log_instr *p;
    if (fmt == NULL)
      fmtsize = 0;
    p = xzalloc (sizeof(*p) + (fmtsize ? (fmtsize + 1) : 0));
    p->prt = prt;
    p->data = data;
    p->off = off;
    if (fmtsize)
      {
	p->arg = (char*) (p + 1);
	memcpy (p->arg, fmt, fmtsize);
	p->arg[fmtsize] = 0;
      }
    else
      p->arg = NULL;
    SLIST_PUSH (&prog->head, p, link);
}

static void
print_str (struct stringbuf *sb, const char *arg)
{
  size_t len;
  if (!arg)
    {
      arg = "-";
      len = 1;
    }
  else
    len = strlen (arg);
  stringbuf_add (sb, arg, len);
}

static void
i_nosys (struct stringbuf *sb, struct http_log_instr *instr,
	 POUND_HTTP *phttp)
{
  print_str (sb, "-");
}

static void
i_print (struct stringbuf *sb, struct http_log_instr *instr,
	 POUND_HTTP *phttp)
{
  print_str (sb, instr->arg);
}

static char *
anon_ip (char *buf)
{
  if (anonymise)
    {
      char *last;

      if ((last = strrchr (buf, '.')) != NULL
	  || (last = strrchr (buf, ':')) != NULL)
	strcpy (++last, "0");
    }
  return buf;
}

static char *
anon_addr2str (char *buf, size_t size, struct addrinfo const *from_host)
{
  if (from_host->ai_family == AF_UNIX)
    strncpy (buf, "socket", size);
  else
    anon_ip (addr2str (buf, size, from_host, 1));
  return buf;
}

static void
i_remote_ip (struct stringbuf *sb, struct http_log_instr *instr,
	     POUND_HTTP *phttp)
{
  char caddr[MAX_ADDR_BUFSIZE];
  print_str (sb, addr2str (caddr, sizeof (caddr), &phttp->from_host, 1));
}

static int
acl_match_ip (ACL *acl, char const *ipstr, struct addrinfo **ret_addr)
{
  struct addrinfo hints, *res, *ap;

  memset (&hints, 0, sizeof (hints));
  hints.ai_family = PF_UNSPEC;
  hints.ai_flags = AI_NUMERICHOST;

  if (getaddrinfo (ipstr, NULL, &hints, &res) == 0)
    {
      int rc = 0;
      for (ap = res; ap; ap = ap->ai_next)
	{
	  if ((rc = acl_match (acl, ap->ai_addr) == 0))
	    break;
	}
      if (rc == 0 && ret_addr)
	*ret_addr = res;
      else
	freeaddrinfo (res);
      return rc;
    }
  return -1;
}

static int
scan_forwarded_header (char const *hdr, ACL *acl, struct addrinfo **ret_addr)
{
  char const *end;
  char *buf = NULL;
  size_t bufsize = 0;
  int rc = -1;

  if (!hdr || !acl)
    return -1;

  end = hdr + strlen (hdr);
  while (end > hdr)
    {
      char const *p;
      size_t len, i, j;

      for (p = end - 1; p > hdr && *p != ','; p--)
	;
      len = end - p;
      if (len + 1 > bufsize)
	{
	  char *newbuf = realloc (buf, len + 1);
	  if (newbuf)
	    {
	      buf = newbuf;
	      bufsize = len + 1;
	    }
	  else
	    {
	      rc = -1;
	      break;
	    }
	}

      i = 0;
      j = 0;
      if (*p == ',')
	j++;
      while (j < len && c_isspace (p[j]))
	j++;
      while (j < len)
	{
	  if (c_isspace (p[j]))
	    break;
	  buf[i++] = p[j++];
	}
      buf[i] = 0;

      if ((rc = acl_match_ip (acl, buf, ret_addr)) != 1)
	break;
      end = p;
    }
  free (buf);
  return rc;
}

static char const *
get_forwarded_header_name (POUND_HTTP *phttp)
{
  if (phttp->svc && phttp->svc->forwarded_header)
    return phttp->svc->forwarded_header;
  if (phttp->lstn->forwarded_header)
    return phttp->lstn->forwarded_header;
  if (forwarded_header)
    return forwarded_header;
  return DEFAULT_FORWARDED_HEADER;
}

static ACL *
get_trusted_ips (POUND_HTTP *phttp)
{
  if (phttp->svc && phttp->svc->trusted_ips)
    return phttp->svc->trusted_ips;
  if (phttp->lstn->trusted_ips)
    return phttp->lstn->trusted_ips;
  if (trusted_ips)
    return trusted_ips;
  return NULL;
}

static char *
get_forwarded_header (POUND_HTTP *phttp)
{
  struct http_header *hdr;
  char const *hname;
  char const *val;
  char *retval = NULL;

  hname = get_forwarded_header_name (phttp);
  if ((hdr = http_header_list_locate_name (&phttp->request.headers,
					   hname, strlen (hname))) != NULL)
    {
      if (is_combinable_header (hdr))
	{
	  if ((val = http_header_get_value (hdr)) != NULL)
	    {
	      if ((retval = strdup (val)) == NULL)
		lognomem ();
	    }
	}
      else
	{
	  struct stringbuf sb;

	  stringbuf_init_log (&sb);
	  for (;;)
	    {
	      size_t len = hdr->val_end - hdr->val_start;

	      stringbuf_add (&sb, hdr->header + hdr->val_start, len);
	      if ((hdr = http_header_list_next (hdr)) != NULL)
		{
		  if (len > 0)
		    stringbuf_add (&sb, ", ", 2);
		}
	      else
		break;
	    }
	  if ((retval = stringbuf_finish (&sb)) == NULL)
	    stringbuf_free (&sb);
	}
    }
  return retval;
}

struct addrinfo *
get_remote_ip (POUND_HTTP *phttp, int forwarded, struct addrinfo **pres)
{
  if (forwarded)
    {
      ACL *acl = get_trusted_ips (phttp);
      if (acl && acl_match (acl, phttp->from_host.ai_addr) == 0)
	{
	  int rc;
	  struct addrinfo *res;
	  char *fwh = get_forwarded_header (phttp);
	  rc = scan_forwarded_header (fwh, acl, &res);
	  free (fwh);
	  if (rc == 0)
	    {
	      *pres = res;
	      return res;
	    }
	}
    }
  *pres = NULL;
  return &phttp->from_host;
}

void
stringbuf_store_ip (struct stringbuf *sb, POUND_HTTP *phttp, int forwarded)
{
  struct addrinfo *res, *tmp;
  char caddr[MAX_ADDR_BUFSIZE];
  res = get_remote_ip (phttp, forwarded, &tmp);
  stringbuf_add_string (sb, anon_addr2str (caddr, sizeof (caddr), res));
  if (tmp)
    freeaddrinfo (tmp);
}

static void
i_forwarded_ip (struct stringbuf *sb, struct http_log_instr *instr,
		POUND_HTTP *phttp)
{
  stringbuf_store_ip (sb, phttp, 1);
}

static void
i_local_ip (struct stringbuf *sb, struct http_log_instr *instr,
		   POUND_HTTP *phttp)
{
  char caddr[MAX_ADDR_BUFSIZE];
  print_str (sb, addr2str (caddr, sizeof (caddr), &phttp->lstn->addr, 1));
}

static void
i_response_size (struct stringbuf *sb, struct http_log_instr *instr,
		 POUND_HTTP *phttp)
{
  stringbuf_printf (sb, "%"PRICLEN, phttp->res_bytes);
}

static void
i_response_size_clf (struct stringbuf *sb, struct http_log_instr *instr,
		     POUND_HTTP *phttp)
{
  if (phttp->res_bytes > 0)
    stringbuf_printf (sb, "%"PRICLEN, phttp->res_bytes);
  else
    stringbuf_add_char (sb, '-');
}

static void
i_protocol (struct stringbuf *sb, struct http_log_instr *instr,
	    POUND_HTTP *phttp)
{
  print_str (sb, pound_http_proto (phttp));
}

static void
i_method (struct stringbuf *sb, struct http_log_instr *instr,
	  POUND_HTTP *phttp)
{
  print_str (sb, method_name (phttp->request.method));
}

static void
i_query (struct stringbuf *sb, struct http_log_instr *instr,
	 POUND_HTTP *phttp)
{
  char const *query = NULL;
  if (http_request_get_query (&phttp->request, &query) == RETRIEVE_OK)
    {
      stringbuf_add_char (sb, '?');
      stringbuf_add_string (sb, query);
    }
}

static void
i_status (struct stringbuf *sb, struct http_log_instr *instr,
	  POUND_HTTP *phttp)
{
  if (instr->arg)
    {
      char const *s = http_request_orig_line (&phttp->response);
      if (s[0] == 0)
	{
	  /* Special backends don't fill in the response */
	  stringbuf_printf (sb, "%3d ", phttp->response_code);
	  print_str (sb, http_status_reason (phttp->response_code));
	}
      else
	stringbuf_add_string (sb, s);
    }
  else
    stringbuf_printf (sb, "%3d", phttp->response_code);
}

enum
  {
    MILLI = 1000,
    MICRO = 1000000
  };

/*
 * If the format starts with begin: (default) the time is taken at the
 * beginning of the request processing. If it starts with end: it is the
 * time when the log entry gets written, close to the end of the request
 * processing. In addition to the formats supported by strftime(3), the
 * following format tokens are supported:
 *     sec		number of seconds since the Epoch
 *     msec		number of milliseconds since the Epoch
 *     usec		number of microseconds since the Epoch
 *     msec_frac	millisecond fraction
 *     usec_frac	microsecond fraction
 * These tokens can not be combined with each other or strftime(3) formatting
 * in the same format string. You can use multiple %{format}t tokens instead.
 */

static void *
phttp_field_ptr (struct http_log_instr *instr, POUND_HTTP *phttp)
{
  size_t off = (size_t) (intptr_t) instr->data;
  return (char*)phttp + off;
}

static void *
phttp_field_ptr1 (struct http_log_instr *instr, POUND_HTTP *phttp)
{
  return (char*)phttp + instr->off;
}

static void
i_timedfl (struct stringbuf *sb, struct http_log_instr *instr,
	   POUND_HTTP *phttp)
{
  struct timespec *ts = phttp_field_ptr (instr, phttp);
  struct tm tm;
  stringbuf_strftime (sb, "[%d/%b/%Y:%H:%M:%S %z]",
		      localtime_r (&ts->tv_sec, &tm));
}

static void
i_timefmt (struct stringbuf *sb, struct http_log_instr *instr,
	   POUND_HTTP *phttp)
{
  struct timespec *ts = phttp_field_ptr (instr, phttp);
  struct tm tm;
  stringbuf_strftime (sb, instr->arg, localtime_r (&ts->tv_sec, &tm));
}

static void
i_time_s (struct stringbuf *sb, struct http_log_instr *instr,
	  POUND_HTTP *phttp)
{
  struct timespec *ts = phttp_field_ptr (instr, phttp);
  stringbuf_printf (sb, "%"PRIu64, (uint64_t) ts->tv_sec);
}

static void
i_time_msec (struct stringbuf *sb, struct http_log_instr *instr,
	     POUND_HTTP *phttp)
{
  struct timespec *ts = phttp_field_ptr (instr, phttp);
  stringbuf_printf (sb, "%"PRIu64,
		    (uint64_t) ts->tv_sec * MILLI + ts->tv_nsec / MICRO);
}

static void
i_time_msec_frac (struct stringbuf *sb, struct http_log_instr *instr,
		  POUND_HTTP *phttp)
{
  struct timespec *ts = phttp_field_ptr (instr, phttp);
  stringbuf_printf (sb, "%03ld", ts->tv_nsec / MICRO);
}

static void
i_time_usec (struct stringbuf *sb, struct http_log_instr *instr,
	     POUND_HTTP *phttp)
{
  struct timespec *ts = phttp_field_ptr (instr, phttp);
  stringbuf_printf (sb, "%"PRIu64,
		    (uint64_t) ts->tv_sec * MICRO + ts->tv_nsec / MILLI);
}

static void
i_time_usec_frac (struct stringbuf *sb, struct http_log_instr *instr,
		  POUND_HTTP *phttp)
{
  struct timespec *ts = phttp_field_ptr (instr, phttp);
  stringbuf_printf (sb, "%06ld", ts->tv_nsec / MILLI);
}

struct argprt
{
  char const *arg;
  int arglen;
  http_log_printer_fn prt;
};
#define ARG(s) s, sizeof(s)-1

static http_log_printer_fn
argprt_find(struct argprt const *ap, char const *arg, int arglen)
{
  for (; ap->arg; ap++)
    if (ap->arglen == arglen && memcmp (ap->arg, arg, arglen) == 0)
      return ap->prt;
  return NULL;
}

struct prefix
{
  char const *pfx;
  int len;
  size_t off0;
  size_t off1;
};

static int
select_prefix2 (struct prefix *ptab, char const **argp, int *lenp,
		size_t *off0p, size_t *off1p)
{
  char const *arg = *argp;
  int len = *lenp;
  int n;
  char *p = memchr (arg, ':', len);
  if (!p)
    return 0;
  n = p - arg;
  for (; ptab->pfx; ptab++)
    {
      if (ptab->len == n && memcmp (arg, ptab->pfx, n) == 0)
	{
	  *argp = arg + n + 1;
	  *lenp = len - n - 1;
	  *off0p = ptab->off0;
	  if (off1p)
	    *off1p = ptab->off1;
	  return 0;
	}
    }
  return -1;
}

static int
select_prefix (struct prefix *ptab, char const **argp, int *lenp,
	       size_t *offp)
{
  return select_prefix2 (ptab, argp, lenp, offp, NULL);
}

static struct argprt timeprt[] = {
  { ARG("s"), i_time_s },
  { ARG("msec"), i_time_msec },
  { ARG("msec_frac"), i_time_msec_frac },
  { ARG("usec"), i_time_usec },
  { ARG("usec_frac"), i_time_usec_frac },
  { NULL }
};

static int
p_time (struct http_log_parser *parser, char const *arg, int len)
{
  static struct prefix ptab[] = {
    { ARG("begin"), offsetof (POUND_HTTP, ts[TS_REQ_START]) },
    { ARG("end"),   offsetof (POUND_HTTP, ts[TS_RESP_END]) },
    { NULL }
  };

  size_t ts_off = offsetof (POUND_HTTP, ts[TS_REQ_START]);
  http_log_printer_fn prt;

  if (arg == NULL)
    {
      prt = i_timedfl;
    }
  else
    {
      if (select_prefix (ptab, &arg, &len, &ts_off))
	{
	  http_log_parser_error (parser, "bad time prefix", arg);
	  return -1;
	}

      if (len == 0)
	{
	  prt = i_timedfl;
	  arg = NULL;
	  len = 0;
	}
      else if ((prt = argprt_find (timeprt, arg, len)) == NULL)
	prt = i_timefmt;
      else
	{
	  arg = NULL;
	  len = 0;
	}
    }
  add_instr (parser->prog, prt, (void*) (intptr_t) ts_off, 0, arg, len);
  return 0;
}

static void
fmt_duration_ms (struct stringbuf *sb, struct http_log_instr *instr,
		 struct timespec *start, struct timespec *end)
{
  if (timespec_is_null (start) || timespec_is_null (end))
    print_str (sb, NULL);
  else
    {
      struct timespec diff = timespec_sub (end, start);
      stringbuf_printf (sb, "%"PRIu64,
			(uint64_t) diff.tv_sec * MILLI + diff.tv_nsec / MICRO);
    }
}

static void
fmt_duration_us (struct stringbuf *sb, struct http_log_instr *instr,
		 struct timespec *start, struct timespec *end)
{
  if (timespec_is_null (start) || timespec_is_null (end))
    print_str (sb, NULL);
  else
    {
      struct timespec diff = timespec_sub (end, start);
      stringbuf_printf (sb, "%"PRIu64,
			(uint64_t) diff.tv_sec * MICRO + diff.tv_nsec / MILLI);
    }
}

static void
fmt_duration_s (struct stringbuf *sb, struct http_log_instr *instr,
		   struct timespec *start, struct timespec *end)
{
  if (timespec_is_null (start) || timespec_is_null (end))
    print_str (sb, NULL);
  else
    {
      struct timespec diff = timespec_sub (end, start);
      stringbuf_printf (sb, "%"PRIu64, (uint64_t) diff.tv_sec);
    }
}

static void
fmt_duration_f (struct stringbuf *sb, struct http_log_instr *instr,
		struct timespec *start, struct timespec *end)
{
  if (timespec_is_null (start) || timespec_is_null (end))
    print_str (sb, NULL);
  else
    {
      struct timespec diff = timespec_sub (end, start);
      stringbuf_printf (sb, "%"PRIu64".%03ld", (uint64_t) diff.tv_sec,
			diff.tv_nsec / MICRO);
    }
}

static void
i_process_time_ms (struct stringbuf *sb, struct http_log_instr *instr,
		   POUND_HTTP *phttp)
{
  fmt_duration_ms (sb, instr,
		   phttp_field_ptr (instr, phttp), &phttp->ts[TS_RESP_END]);
}

static void
i_process_time_us (struct stringbuf *sb, struct http_log_instr *instr,
		   POUND_HTTP *phttp)
{
  fmt_duration_us (sb, instr,
		   phttp_field_ptr (instr, phttp), &phttp->ts[TS_RESP_END]);
}

static void
i_process_time_s (struct stringbuf *sb, struct http_log_instr *instr,
		  POUND_HTTP *phttp)
{
  fmt_duration_s (sb, instr,
		  phttp_field_ptr (instr, phttp), &phttp->ts[TS_RESP_END]);
}

static void
i_process_time_f (struct stringbuf *sb, struct http_log_instr *instr,
		  POUND_HTTP *phttp)
{
  fmt_duration_f (sb, instr,
		  phttp_field_ptr (instr, phttp), &phttp->ts[TS_RESP_END]);
}

static int
p_process_time (struct http_log_parser *parser, char const *arg, int len)
{
  http_log_printer_fn prt;
  static struct prefix ptab[] = {
    { ARG("init"), offsetof (POUND_HTTP, ts[TS_INIT]) },
    { ARG("req"),  offsetof (POUND_HTTP, ts[TS_REQ_START]) },
    { ARG("reqend"), offsetof (POUND_HTTP, ts[TS_REQ_END]) },
    { ARG("be"),   offsetof (POUND_HTTP, ts[TS_BE_START]) },
    { NULL }
  };
  static struct argprt proctimeprt[] = {
    { ARG("s"), i_process_time_s },
    { ARG("f"), i_process_time_f },
    { ARG("ms"), i_process_time_ms },
    { ARG("us"), i_process_time_us },
    { NULL }
  };
  size_t ts_off = offsetof (POUND_HTTP, ts[TS_REQ_START]);

  if (arg == NULL)
    prt = i_process_time_s;
  else
    {
      if (select_prefix (ptab, &arg, &len, &ts_off))
	{
	  http_log_parser_error (parser, "bad process time prefix", arg);
	  return -1;
	}
      if (len == 0)
	{
	  prt = i_process_time_s;
	  arg = NULL;
	  len = 0;
	}
      else if ((prt = argprt_find (proctimeprt, arg, len)) == NULL)
	{
	  http_log_parser_error (parser, "bad process time format", arg);
	  return -1;
	}
      else
	{
	  arg = NULL;
	  len = 0;
	}
    }
  add_instr (parser->prog, prt, (void*) (intptr_t) ts_off, 0, arg, len);
  return 0;
}

static void
i_duration_ms (struct stringbuf *sb, struct http_log_instr *instr,
	       POUND_HTTP *phttp)
{
  fmt_duration_ms (sb, instr,
		   phttp_field_ptr (instr, phttp),
		   phttp_field_ptr1 (instr, phttp));
}

static void
i_duration_us (struct stringbuf *sb, struct http_log_instr *instr,
	       POUND_HTTP *phttp)
{
  fmt_duration_us (sb, instr,
		   phttp_field_ptr (instr, phttp),
		   phttp_field_ptr1 (instr, phttp));
}

static void
i_duration_s (struct stringbuf *sb, struct http_log_instr *instr,
	      POUND_HTTP *phttp)
{
  fmt_duration_s (sb, instr,
		  phttp_field_ptr (instr, phttp),
		  phttp_field_ptr1 (instr, phttp));
}

static void
i_duration_f (struct stringbuf *sb, struct http_log_instr *instr,
	      POUND_HTTP *phttp)
{
  fmt_duration_f (sb, instr,
		  phttp_field_ptr (instr, phttp),
		  phttp_field_ptr1 (instr, phttp));
}

static int
p_duration (struct http_log_parser *parser, char const *arg, int len)
{
  http_log_printer_fn prt;
  static struct prefix ptab[] = {
    { ARG("init"),
      offsetof (POUND_HTTP, ts[TS_INIT]),
      offsetof (POUND_HTTP, ts[TS_REQ_START]) },
    { ARG("header"),
      offsetof (POUND_HTTP, ts[TS_REQ_START]),
      offsetof (POUND_HTTP, ts[TS_REQ_END]) },
    { ARG("select"),
      offsetof (POUND_HTTP, ts[TS_REQ_END]),
      offsetof (POUND_HTTP, ts[TS_SELECT]) },
    { ARG("be"),
      offsetof (POUND_HTTP, ts[TS_BE_START]),
      offsetof (POUND_HTTP, ts[TS_RESP_END]) },
    { ARG("resp"),
      offsetof (POUND_HTTP, ts[TS_SELECT]),
      offsetof (POUND_HTTP, ts[TS_RESP_END]) },
    { ARG("totalreq"),
      offsetof (POUND_HTTP, ts[TS_REQ_START]),
      offsetof (POUND_HTTP, ts[TS_RESP_END]) },
    { ARG("grandtotal"),
      offsetof (POUND_HTTP, ts[TS_INIT]),
      offsetof (POUND_HTTP, ts[TS_RESP_END]) },
    { NULL }
  };
  static struct argprt proctimeprt[] = {
    { ARG("s"), i_duration_s },
    { ARG("f"), i_duration_f },
    { ARG("ms"), i_duration_ms },
    { ARG("us"), i_duration_us },
    { NULL }
  };
  size_t ts_off[2] = {
    offsetof (POUND_HTTP, ts[TS_REQ_START]),
    offsetof (POUND_HTTP, ts[TS_RESP_END])
  };

  if (arg == NULL)
    prt = i_duration_us;
  else
    {
      if (select_prefix2 (ptab, &arg, &len, &ts_off[0], &ts_off[1]))
	{
	  http_log_parser_error (parser, "bad duration prefix", arg);
	  return -1;
	}
      if (len == 0)
	prt = i_duration_s;
      else if ((prt = argprt_find (proctimeprt, arg, len)) == NULL)
	{
	  http_log_parser_error (parser, "bad duratiom format", arg);
	  return -1;
	}
    }
  add_instr (parser->prog, prt, (void*) (intptr_t) ts_off[0], ts_off[1],
	     NULL, 0);
  return 0;
}

static void
i_user_name (struct stringbuf *sb, struct http_log_instr *instr,
	     POUND_HTTP *phttp)
{
  char *user;
  if (http_request_get_basic_auth (&phttp->request, &user, NULL))
    user = NULL;
  print_str (sb, user);
  free (user);
}

static void
i_url (struct stringbuf *sb, struct http_log_instr *instr,
       POUND_HTTP *phttp)
{
  char const *val = NULL;
  http_request_get_path (&phttp->request, &val);
  print_str (sb, val);
}

static void
i_tid (struct stringbuf *sb, struct http_log_instr *instr,
       POUND_HTTP *phttp)
{
  stringbuf_printf (sb, "%"PRItid, POUND_TID ());
}

static void
i_request (struct stringbuf *sb, struct http_log_instr *instr,
	   POUND_HTTP *phttp)
{
  print_str (sb, http_request_orig_line (&phttp->request));
}

static void
i_backend (struct stringbuf *sb, struct http_log_instr *instr,
	   POUND_HTTP *phttp)
{
  if (phttp->backend)
    {
      char caddr[MAX_ADDR_BUFSIZE];
      print_str (sb, str_be (caddr, sizeof (caddr), phttp->backend));
    }
  else
    print_str (sb, NULL);
}

static void
i_service (struct stringbuf *sb, struct http_log_instr *instr,
	   POUND_HTTP *phttp)
{
  print_str (sb, phttp->svc ? phttp->svc->name : NULL);
}

static void
i_listener (struct stringbuf *sb, struct http_log_instr *instr,
	    POUND_HTTP *phttp)
{
  print_str (sb, phttp->lstn->name);
}

static struct argprt nameprt[] = {
  { ARG("backend"), i_backend },
  { ARG("service"), i_service },
  { ARG("listener"), i_listener },
  { NULL }
};

static int
p_objname (struct http_log_parser *parser, char const *arg, int len)
{
  http_log_printer_fn prt;

  if ((prt = argprt_find (nameprt, arg, len)) == NULL)
    {
      http_log_parser_error (parser, "unrecognized Pound object name", arg);
      return -1;
    }
  add_instr (parser->prog, prt, NULL, 0, NULL, 0);
  return 0;
}

static void
i_backend_locus (struct stringbuf *sb, struct http_log_instr *instr,
		 POUND_HTTP *phttp)
{
  if (phttp->backend)
    stringbuf_format_locus_range (sb, &phttp->backend->locus);
  else
    print_str (sb, NULL);
}

static void
i_service_locus (struct stringbuf *sb, struct http_log_instr *instr,
		 POUND_HTTP *phttp)
{
  if (phttp->svc)
    stringbuf_format_locus_range (sb, &phttp->svc->locus);
  else
    print_str (sb, NULL);
}

static void
i_listener_locus (struct stringbuf *sb, struct http_log_instr *instr,
		 POUND_HTTP *phttp)
{
  stringbuf_format_locus_range (sb, &phttp->lstn->locus);
}

static struct argprt locprt[] = {
  { ARG("backend"), i_backend_locus },
  { ARG("service"), i_service_locus },
  { ARG("listener"), i_listener_locus },
  { NULL }
};

static int
p_objloc (struct http_log_parser *parser, char const *arg, int len)
{
  http_log_printer_fn prt;

  if ((prt = argprt_find (locprt, arg, len)) == NULL)
    {
      http_log_parser_error (parser, "unrecognized Pound object name", arg);
      return -1;
    }
  add_instr (parser->prog, prt, NULL, 0, NULL, 0);
  return 0;
}

#define F_NONE      0
#define F_CLF       0x1
#define F_PORTSTRIP 0x2
#define F_LOCALIP   0x4

static void
print_header (struct stringbuf *sb, char const *name, POUND_HTTP *phttp,
	      int flags)
{
  struct http_header *hdr;
  char const *val = NULL;

  if (name &&
      (hdr = http_header_list_locate_name (&phttp->request.headers, name,
					   strlen (name))) != NULL)
    val = http_header_get_value (hdr);
  if (!val)
    {
      if (flags & F_LOCALIP)
	{
	  char caddr[MAX_ADDR_BUFSIZE];
	  print_str (sb, addr2str (caddr, sizeof (caddr),
				   &phttp->lstn->addr, 1));
	  return;
	}
      else if (!(flags & F_CLF))
	return;
    }
  else if (flags & F_PORTSTRIP)
    {
      char *p;
      if ((p = strrchr (val, ':')) != NULL)
	{
	  stringbuf_add (sb, val, p - val);
	  return;
	}
    }
  print_str (sb, val);
}

static void
i_header (struct stringbuf *sb, struct http_log_instr *instr,
	  POUND_HTTP *phttp)
{
  print_header (sb, instr->arg, phttp, F_NONE);
}

static void
i_header_clf (struct stringbuf *sb, struct http_log_instr *instr,
	      POUND_HTTP *phttp)
{
  print_header (sb, instr->arg, phttp, F_CLF);
}


static void
i_server_name (struct stringbuf *sb, struct http_log_instr *instr,
	       POUND_HTTP *phttp)
{
  print_header (sb, "Host", phttp, F_LOCALIP | F_PORTSTRIP);
}

static void
i_listener_port (struct stringbuf *sb, struct http_log_instr *instr,
		 POUND_HTTP *phttp)
{
  char portstr[6];
  char *port = NULL;
  if (getnameinfo (phttp->lstn->addr.ai_addr, phttp->lstn->addr.ai_addrlen,
		   NULL, 0,
		   portstr, sizeof (portstr), NI_NUMERICSERV) == 0)
    port = portstr;
  print_str (sb, port);
}

enum
  {
    SPEC_NO_ARG,
    SPEC_REQ_ARG,
    SPEC_OPT_ARG,
  };

struct http_log_spec
{
  int ch;                   /* Specifier character. */
  http_log_printer_fn prt;  /* Printer function. */
  int arg;                  /* Argument requirement (see constants above). */
  int (*parser) (struct http_log_parser *, char const *, int);
};

static struct http_log_spec http_log_spec[] = {
    /* The percent sign */
    { '%', i_print },
    /* Remote IP-address */
    { 'a', i_forwarded_ip },
    /* Local IP-address */
    { 'A', i_local_ip },
    /* Size of response in bytes. */
    { 'B', i_response_size },
    /* Size of response in bytes in CLF format, i.e. a '-' rather
       than a 0 when no bytes are sent. */
    { 'b', i_response_size_clf },
    /* %D          The time taken to serve the request, in microseconds.
       %{UNIT}D    Same as %{UNIT}T.
       %{init:UNIT}D
		   Time between establishing the connection or sending last
		   byte of the previous response and receiving first byte of
		   the request.
       %{header:UNIT}D
		   Total time reading the request headers, i.e. between
		   receiving first byte of the request and sending it over
		   to the backend.
       %{be:UNIT}D
		   Time between sending first byte to the backend and sending
		   last byte of the response to the client.
       %{totalreq:UNIT}D
		   Time between receiving first byte of the request and
		   sending last byte of the response to the client.
       %{grandtotal:UNIT}D
		   Time between establishing the connection or sending last
		   byte of the previous response and sending last byte of
		   the response to the client.
    */
    { 'D', NULL, SPEC_OPT_ARG, p_duration },
    /* Remote hostname - same as %a */
    { 'h', i_remote_ip },
    /* The request protocol. */
    { 'H', i_protocol },
    /* The contents of VARNAME: header line(s) in the request sent to the
       server. */
    { 'i', i_header, SPEC_REQ_ARG },
    /* Same as %i, but in CLF format. */
    { 'I', i_header_clf, SPEC_REQ_ARG },
    { 'l', i_nosys },
    /* Object locus & name:
       %{backend}N
       %{service}N
       %{listener}N */
    { 'L', NULL, SPEC_REQ_ARG, p_objloc },
    { 'N', NULL, SPEC_REQ_ARG, p_objname },
    /* The request method. */
    { 'm', i_method },
    /* The canonical port of the server serving the request. */
    { 'p', i_listener_port },
    /* Thread ID */
    { 'P', i_tid },
    /* The query string (prepended with a ? if a query string exists,
       otherwise an empty string). */
    { 'q', i_query },
    /* First line of request. */
    { 'r', i_request },
    /* Status */
    { 's', i_status, SPEC_OPT_ARG },
    /* %t          Time the request was received (standard english format)
       %{format}t  The time, in the form given by format, which should be in
		   strftime(3) format. (potentially localized) */
    { 't', NULL, SPEC_OPT_ARG, p_time },
    /* %T          The time taken to serve the request, in seconds.
       %{UNIT}T    The time taken to serve the request, in a time unit given
		   by UNIT. Valid units are ms for milliseconds, us for
		   microseconds, s for seconds, and f for seconds with
		   fractional part. Using s gives the same result as %T
		   without any format; using us gives the same result as %D. */
    { 'T', NULL, SPEC_OPT_ARG, p_process_time },
    /* Remote user. */
    { 'u', i_user_name },
    /* The URL path requested, not including any query string. */
    { 'U', i_url },
    /* Listener name */
    { 'v', i_server_name },
    { 0 }
};

static struct http_log_spec *
find_spec (int c)
{
  struct http_log_spec *p;

  for (p = http_log_spec; p->ch; p++)
    if (p->ch == c)
      return p;
  return NULL;
}

static struct http_log_prog http_log_tab[MAX_HTTP_LOG_FORMATS];
static int http_log_next;

char const *
http_log_name (int n)
{
  if (n >= 0 && n < MAX_HTTP_LOG_FORMATS)
    return http_log_tab[n].name;
  return NULL;
}

static int
find_log_prog (char const *name, int *alloc)
{
  int i;

  if (alloc)
    *alloc = 0;
  for (i = 0; i < http_log_next; i++)
    if (strcmp (http_log_tab[i].name, name) == 0)
      return i;
  if (!alloc)
    return -1;
  if (http_log_next == MAX_HTTP_LOG_FORMATS)
    return -1;
  *alloc = 1;
  i = http_log_next++;
  memset (&http_log_tab[i], 0, sizeof (http_log_tab[i]));
  http_log_tab[i].name = xstrdup (name);
  return i;
}

int
http_log_format_find (char const *name)
{
  return find_log_prog (name, NULL);
}

int
http_log_format_check (int n)
{
  if (n < 0 || n >= http_log_next)
    return -1;
  return 0;
}

int
http_log_format_compile (char const *name, char const *fmt,
			 void (*logfn) (void *, int, char const *, int),
			 void *logdata)
{
  struct http_log_parser parser;
  char *p;
  size_t len;
  int i;
  int alloc;

  i = find_log_prog (name, &alloc);
  if (i == -1)
    {
      logfn (logdata, 1, "format table full", -1);
      return -1;
    }
  else if (!alloc)
    {
      logfn (logdata, 1, "format already defined", -1);
      return -1;
    }

  parser.prog = http_log_tab + i;
  parser.fmt = fmt;
  parser.cur = fmt;
  parser.logfn = logfn;
  parser.logdata = logdata;

  SLIST_INIT (&parser.prog->head);
  while ((p = strchr (parser.cur, '%')))
    {
      char *arg = NULL;
      size_t arglen;
      struct http_log_spec *tptr;

      len = p - parser.cur;
      if (len)
	add_instr (parser.prog, i_print, NULL, 0, parser.cur, len);
      p++;
      if (*p == '>' && p[1] == 's')
	{
	  arg = "1";
	  arglen = 1;
	  p++;
	}
      else if (*p == '{')
	{
	  char *q = strchr (p + 1, '}');

	  if (!q)
	    {
	      http_log_parser_error (&parser, "missing terminating `}'", p);
	      add_instr (parser.prog, i_print, NULL, 0, p - 1, 2);
	      parser.cur = p + 1;
	      continue;
	    }
	  arglen = q - p - 1;
	  arg = p + 1;
	  p = q + 1;
	}

      tptr = find_spec (*p);
      if (!tptr)
	{
	  http_log_parser_error (&parser, "unknown format char", p);
	  add_instr (parser.prog, i_print, NULL, 0,
		     parser.cur, p - parser.cur + 1);
	}
      else
	{
	  switch (tptr->arg)
	    {
	    case SPEC_NO_ARG:
	      if (arg)
		{
		  http_log_parser_warning (&parser,
					   "format specifier does not "
					   "take arguments",
					   p);
		  arg = NULL;
		}
	      break;

	    case SPEC_OPT_ARG:
	      break;

	    case SPEC_REQ_ARG:
	      if (!arg)
		{
		  http_log_parser_error (&parser,
					 "format specifier requires argument",
					 p);
		  return -1;
		}
	    }
	  if (tptr->ch == '%')
	    {
	      /* Special case */
	      arg = "%";
	      arglen = 1;
	    }
	  if (tptr->parser)
	    {
	      if (tptr->parser (&parser, arg, arglen))
		return -1;
	    }
	  else
	    add_instr (parser.prog, tptr->prt, NULL, 0, arg, arglen);
	}
      parser.cur = p + 1;
    }
  len = strlen (parser.cur);
  if (len)
    add_instr (parser.prog, i_print, NULL, 0, parser.cur, len);
  return i;
}

static int
phttp_log_level (POUND_HTTP *phttp)
{
  return phttp->lstn->log_level == -1 ? log_level : phttp->lstn->log_level;
}

void
http_log (POUND_HTTP *phttp)
{
  struct stringbuf sb;
  struct http_log_prog *prog;
  struct http_log_instr *ip;
  char *msg;
  int lev = phttp_log_level (phttp);

  if (http_log_format_check (lev))
    return;
  if (phttp->svc &&
      (STATUS_MASK (phttp->response_code) & phttp->log_suppress_mask))
    return;
  prog = http_log_tab + lev;
  if (SLIST_EMPTY (&prog->head))
    return;

  stringbuf_init_log (&sb);
  SLIST_FOREACH (ip, &prog->head, link)
    {
      ip->prt (&sb, ip, phttp);
    }
  if ((msg = stringbuf_finish (&sb)) == NULL)
    {
      logmsg (LOG_ERR, "error formatting log message");
    }
  else
    {
      logmsg (LOG_INFO, "%s", msg);
    }
  stringbuf_free (&sb);
}
