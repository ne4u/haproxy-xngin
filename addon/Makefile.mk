# Pulled in by HAProxy's Makefile through EXTRA_MAKE=<path to this directory>.
XNGIN_DIR := $(patsubst %/,%,$(dir $(lastword $(MAKEFILE_LIST))))
OPTIONS_OBJS += $(addprefix $(XNGIN_DIR)/,filter.o conn.o tls.o xnap.o ja4.o)
