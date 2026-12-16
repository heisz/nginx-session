#
# Autoconf macro definitions for the session manager server.
#
# Copyright (C) 2018-2026 J.M. Heisz.  All Rights Reserved.
# See the LICENSE file accompanying the distribution your rights to use
# this software.
#

####### Part A - Standard Autoconf Header Elements #######

AC_REVISION(0.1.0)dnl

# Standard initialization sequence defines package details
AC_INIT([nginx-manager], [0.1.0])
# Secret location for the standard configuration scripts
AC_CONFIG_AUX_DIR(configure-scripts)
AC_MSG_RESULT([Configuring nginx session manager - version 0.1.0])
AM_CONFIG_HEADER(config.h)

# Uses libtool notation for sub-library compilation
AM_PROG_AR
LT_INIT
AM_PROG_AS

# Configure the automake system and target host instance
AM_INIT_AUTOMAKE([-Wall foreign subdir-objects])
AC_CANONICAL_HOST

####### Part B - Build/Compilation/Release Tool Determination #######

# Standard subdirectory make and compilation tests
AC_PROG_MAKE_SET
AM_PROG_CC_C_O
# AC_PROG_CC

####### Part C - Target and Build Type Determination #######

configDate=`date "+%Y-%m-%d %T"`
AC_DEFINE_UNQUOTED([CONFIGUREDATE], ["$configDate"],
                   [Configuration/build date for version display])

# Define current year for copyright purposes
AC_DEFINE_UNQUOTED([CURRENT_YEAR], ["$year"],
                   [Current year used for copyright])

# Support build labelling
AC_ARG_WITH(label,
[  --with-label            provide an explicit label for this build ],
[
    AC_DEFINE_UNQUOTED([BUILDLABEL], ["Label: \"${withval}\"\\n"],
                       [Explicit label associated with the build])
],
[
    AC_DEFINE_UNQUOTED([BUILDLABEL], [""],
                       [Empty placeholder for label associated with the build])
])

# Handle architecture specific compilation for assembly elements
case "$host_cpu" in
     x86_64* | amd64*)
        AM_CONDITIONAL([ARCH_XA64], [true])
        AM_CONDITIONAL([ARCH_ARM64], [false])
        ;;
    aarch64* | arm64*)
        AM_CONDITIONAL([ARCH_XA64], [false])
        AM_CONDITIONAL([ARCH_ARM64], [true])
        ;;
    *)
        AC_MSG_ERROR([Unsupported architecture: $host_cpu])
        ;;
esac

####### Part D - Dependent Product/Library Determination #######

# Link to static OpenSSL Nginx build
AC_ARG_WITH(openssl,
[  --with-openssl           Indicate root of local/static OpenSSL build directory ],
[
    if test ! -d "${withval}"; then
        AC_MSG_ERROR([--with-openssl requires an OpenSSL build directory])
    fi
    if test ! -f "${withval}/libcrypto.a"; then
        AC_MSG_ERROR([Unable to locate ${withval}/libcrypto.a])
    fi
    if test ! -f "${withval}/include/openssl/crypto.h"; then
        AC_MSG_ERROR([Unable to locate ${withval}/include/openssl/crypto.h])
    fi
    OPENSSL_ROOT=`cd ${withval} && pwd`
    OPENSSL_INCLUDE="-I${OPENSSL_ROOT}/include"
    AC_SUBST(OPENSSL_INCLUDE)
    OPENSSL_LIB="${OPENSSL_ROOT}/libcrypto.a"
    AC_SUBST(OPENSSL_LIB)
    AC_MSG_NOTICE([Statically linking OpenSSL from ${OPENSSL_ROOT}])
],
[
    OPENSSL_LIB="-lcrypto"
    AC_SUBST(OPENSSL_LIB)
])

# Link to static zlib Nginx build
AC_ARG_WITH(zlib,
[  --with-zlib           Indicate root of local/static zlib build directory ],
[
    if test ! -d "${withval}"; then
        AC_MSG_ERROR([--with-zlib requires a zlib build directory])
    fi
    if test ! -f "${withval}/libz.a"; then
        AC_MSG_ERROR([Unable to locate ${withval}/libz.a])
    fi
    if test ! -f "${withval}/zlib.h"; then
        AC_MSG_ERROR([Unable to locate ${withval}/zlib.h])
    fi
    ZLIB_ROOT=`cd ${withval} && pwd`
    ZLIB_INCLUDE="-I${ZLIB_ROOT}"
    AC_SUBST(ZLIB_INCLUDE)
    ZLIB_LIB="${ZLIB_ROOT}/libz.a"
    AC_SUBST(ZLIB_LIB)
    AC_MSG_NOTICE([Statically linking zlib from ${ZLIB_ROOT}])
],
[
    ZLIB_LIB="-lz"
    AC_SUBST(ZLIB_LIB)
])

# Determine if MySQL is available and provide associated definitions
AC_CHECK_PROGS(MYSQL_CONFIG, mysql_config)
if test -n "${MYSQL_CONFIG}"; then
    AC_MSG_NOTICE([Found MySQL/MariaDB client support, linking])
    AC_DEFINE([HAVE_MYSQL_DB], [1],
              [Define to 1 if you have build support for MySQL client])
    MYSQL_SRCDIR="mysql"
    MYSQL_INCLUDE=`${MYSQL_CONFIG} --include`
    MYSQL_LIB=`${MYSQL_CONFIG} --libs`
    MYSQL_DRV_SRC="../toolkit/src/db/mysql/dbfmysql.c"
    AC_SUBST(MYSQL_SRCDIR)
    AC_SUBST(MYSQL_INCLUDE)
    AC_SUBST(MYSQL_LIB)
fi
AM_CONDITIONAL([INCLUDE_MYSQL_DRV], [ test -n "${MYSQL_CONFIG}" ])

# Link to static PostgreSQL client install or discover one
AC_ARG_WITH(pgsql,
[  --with-pgsql          Indicate root of local/static PostgreSQL directory ],
[
    if test ! -d "${withval}"; then
        AC_MSG_ERROR([--with-pgsql requires an PostgreSQL directory])
    fi
    PGSQL_ROOT=`cd ${withval} && pwd`
    PGSQL_LIB_DIR="${PGSQL_ROOT}/lib"
    PGSQL_INCLUDE="-I${PGSQL_ROOT}/include"
    if test ! -f "${PGSQL_LIB_DIR}/libpq.a"; then
        AC_MSG_ERROR([Unable to locate ${PGSQL_LIB_DIR}/libpq.a])
    fi
    if test ! -f "${PGSQL_ROOT}/include/libpq-fe.h"; then
        AC_MSG_ERROR([Unable to locate ${PGSQL_ROOT}/include/libpq-fe.h])
    fi
    PGSQL_LIB="${PGSQL_LIB_DIR}/libpq.a"
    # Static libpq depends on the common/port support libraries
    for pglib in libpgcommon_shlib.a libpgport_shlib.a; do
        if test -f "${PGSQL_LIB_DIR}/${pglib}"; then
            PGSQL_LIB="${PGSQL_LIB} ${PGSQL_LIB_DIR}/${pglib}"
        fi
    done
    # SSL-enabled libpq pulls in libssl, which must precede libcrypto
    AC_MSG_CHECKING([whether static libpq requires libssl])
    if grep -a -q "SSL_CTX_new" "${PGSQL_LIB_DIR}/libpq.a"; then
        AC_MSG_RESULT([yes])
        if test -n "${OPENSSL_ROOT}"; then
            if test ! -f "${OPENSSL_ROOT}/libssl.a"; then
                AC_MSG_ERROR([Unable to locate ${OPENSSL_ROOT}/libssl.a])
            fi
            OPENSSL_LIB="${OPENSSL_ROOT}/libssl.a ${OPENSSL_LIB}"
        else
            OPENSSL_LIB="-lssl ${OPENSSL_LIB}"
        fi
    else
        AC_MSG_RESULT([no])
    fi
    AC_MSG_NOTICE([Statically linking PostgreSQL client from ${PGSQL_ROOT}])
],
[
    AC_CHECK_PROGS(PGSQL_CONFIG, pg_config)
    if test -n "${PGSQL_CONFIG}"; then
        PGSQL_INCLUDE_DIR=`${PGSQL_CONFIG} --includedir`
        PGSQL_INCLUDE="-I${PGSQL_INCLUDE_DIR}"
        PGSQL_LIB_DIR=`${PGSQL_CONFIG} --libdir`
        PGSQL_LIB="-Wl,-rpath=${PGSQL_LIB_DIR} -L${PGSQL_LIB_DIR} -lpq"
        AC_MSG_NOTICE([Dynamically linking PostgreSQL from ${PGSQL_LIB_DIR}])
    fi
])
if test -n "${PGSQL_ROOT}" || test -n "${PGSQL_CONFIG}"; then
    AC_DEFINE([HAVE_PGSQL_DB], [1],
              [Define to 1 if you have build support for PostgreSQL client])
    PGSQL_SRCDIR="pgsql"
    AC_SUBST(PGSQL_SRCDIR)
    AC_SUBST(PGSQL_INCLUDE)
    AC_SUBST(PGSQL_LIB)
else
    AC_MSG_NOTICE([PostgreSQL client support not found, disabled])
fi
AM_CONDITIONAL([INCLUDE_PGSQL_DRV],
               [ test -n "${PGSQL_ROOT}" || test -n "${PGSQL_CONFIG}" ])

####### Part E - System-Specific Headers/Libraries/Options #######

# Build config.h for header availability determination
AC_CHECK_HEADERS([fcntl.h])
AC_CHECK_HEADERS([sys/time.h])
AC_CHECK_HEADERS([arpa/inet.h])
AC_CHECK_HEADERS([netinet/in.h])
AC_CHECK_HEADERS([endian.h])
AC_CHECK_HEADERS([sys/endian.h])
AC_CHECK_HEADERS([byteswap.h])
AC_CHECK_HEADERS([poll.h])
AC_CHECK_HEADERS([sys/epoll.h])
AC_CHECK_HEADERS([sys/signalfd.h])

####### All Done - Generate Configuration Specific Files #######

AC_CONFIG_FILES([Makefile
                 src/Makefile
                ])
AC_OUTPUT
