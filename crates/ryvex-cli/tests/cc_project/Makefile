# A small C project as Makefiles have them: several directories, a static
# library made with ar, the rules of the headers written by the compiler
# (-MMD -MP), a header read before each file (-include). The tests of
# ryvex-cli build it with CC="ryvex cc" and with the system's compiler.

CC ?= cc
AR ?= ar
CFLAGS = -O2 -g -Wall -Wextra -std=c99 -pthread -fPIC -fno-common -ffunction-sections \
	-Iinclude -iquote lib -DGREETING='"hello"' -include config.h -MMD -MP
LDFLAGS = -pthread -L.
LDLIBS = -lshapes -lm

OBJS = main.o
LIBOBJS = lib/shape.o lib/table.o lib/text.o

all: demo

libshapes.a: $(LIBOBJS)
	$(AR) rcs $@ $^

demo: $(OBJS) libshapes.a
	$(CC) $(LDFLAGS) -o $@ $(OBJS) $(LDLIBS)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f demo libshapes.a $(OBJS) $(LIBOBJS) $(OBJS:.o=.d) $(LIBOBJS:.o=.d)

.PHONY: all clean

-include $(OBJS:.o=.d) $(LIBOBJS:.o=.d)
