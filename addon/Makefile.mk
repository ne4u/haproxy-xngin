# Pulled in by HAProxy's Makefile through EXTRA_MAKE=<path to this directory>.
XNGIN_DIR := $(patsubst %/,%,$(dir $(lastword $(MAKEFILE_LIST))))
OPTIONS_OBJS += $(addprefix $(XNGIN_DIR)/,filter.o config.o group.o conn.o client.o tls.o ban.o cache.o xnap.o ja4.o fp.o)
