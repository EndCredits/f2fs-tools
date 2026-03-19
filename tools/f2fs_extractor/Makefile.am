## Makefile.am for f2fs_extractor

AM_CPPFLAGS = ${libuuid_CFLAGS} ${liblz4_CFLAGS} ${libcap_CFLAGS} ${libselinux_CFLAGS} \
	-I$(top_srcdir)/include -I$(top_srcdir)/fsck
AM_CFLAGS = -Wall -D_FILE_OFFSET_BITS=64

sbin_PROGRAMS = f2fs_extractor

f2fs_extractor_SOURCES = f2fs_extractor.c
f2fs_extractor_LDADD = \
	${libuuid_LIBS} \
	${liblz4_LIBS} \
	${libcap_LIBS} \
	${libselinux_LIBS} \
	$(top_builddir)/lib/libf2fs.la \
	$(top_builddir)/fsck/fsck.o \
	$(top_builddir)/fsck/node.o \
	$(top_builddir)/fsck/xattr.o \
	$(top_builddir)/fsck/dump.o \
	$(top_builddir)/fsck/mount.o \
	$(top_builddir)/fsck/dir.o \
	$(top_builddir)/fsck/segment.o \
	$(top_builddir)/fsck/compress.o \
	$(top_builddir)/fsck/quotaio.o \
	$(top_builddir)/fsck/quotaio_tree.o \
	$(top_builddir)/fsck/quotaio_v2.o \
	$(top_builddir)/fsck/mkquota.o \
	$(top_builddir)/fsck/resize.o \
	$(top_builddir)/fsck/defrag.o \
	$(top_builddir)/fsck/dict.o