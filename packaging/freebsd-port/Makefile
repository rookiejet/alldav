# alldavd - FreeBSD port (DESIGN Sec. 12).
#
# Maintainer: Mazen <mazen@illumed.net>
# WWW: https://github.com/rookiejet/alldav
#
# Build a package locally (no poudriere needed):
#   make -C packaging/freebsd-port package
# produces alldavd-<version>.txz under ./work/pkg/ (configurable
# via PKGDIR). Install into a jail with:
#   pkg add /path/to/alldavd-<version>.txz
# The port is a local (pre-submission) port: it fetches no
# distfile, the CMake build runs against the tree it lives in
# (WRKSRC defaults to the repository root two levels up; set
# ALLDAV_WRKSRC to point elsewhere). h2o is vendored in the
# tree (deps/h2o), so the package does not depend on www/h2o.

PORTNAME=	alldavd
PORTVERSION=	0.1.0
CATEGORIES=	www
MASTER_SITES=	# none: local port
DISTFILES=

MAINTAINER=	mazen@illumed.net
COMMENT=	CalDAV/CardDAV/WebDAV server (alldav production daemon)
WWW=		https://github.com/rookiejet/alldav

LICENSE=	MIT
LICENSE_FILE=	${WRKSRC}/LICENSE

# Runtime dependencies mirror the CMake feature probes exactly:
# libical (CalDAV/CardDAV), OpenLDAP (auth backend), libargon2
# (app-password backend). OpenSSL comes from base (libssl.so.35
# on FreeBSD 15) only, enforced by ALLDAV_OPENSSL_BASE_ONLY in
# CMAKE_ARGS below: the configure fails if a ports OpenSSL under
# /usr/local wins the find, so the package never depends on
# pkg openssl. The ssl USES module is intentionally not used:
# it resolves only the ports-tree provider names (openssl30/31)
# and rejects the base provider this package is built against.
LIB_DEPENDS=	libical.so:devel/libical \
		libldap.so:net/openldap26-client \
		libargon2.so:security/libargon2

USES=		cmake localbase
# The CMake man-page rules need lowdown on PATH (/usr/bin/awk
# is used for the roff post-processing).
BUILD_DEPENDS=	lowdown:textproc/lowdown

# The port lives in packaging/freebsd-port; the source tree is
# two levels up. WRKSRC is the tree itself (no extract step:
# there is no distfile to fetch, and NO_WRKSUBDIR would point
# EXTRACT_WRKDIR inside the workdir the clean step removes).
ALLDAV_WRKSRC?=	${.CURDIR}/../..
WRKSRC=		${ALLDAV_WRKSRC}
BUILD_WRKSRC=	${WRKDIR}/.build

CMAKE_ARGS=	-DALLDAV_USE_H2O=ON \
		-DALLDAV_BUILD_TESTS=OFF \
		-DALLDAV_BUILD_FUZZ=OFF \
		-DALLDAV_WERROR=OFF \
		-DALLDAV_OPENSSL_BASE_ONLY=ON

OPTIONS_DEFINE=	NEXTCLOUD
OPTIONS_DEFAULT=	NEXTCLOUD
NEXTCLOUD_DESC=	Build libnextcloud (needs OpenSSL libcrypto)
NEXTCLOUD_CMAKE_BOOL=	ALLDAV_USE_NEXTCLOUD

USERS=		alldav
GROUPS=		alldav

post-install:
	${MKDIR} ${STAGEDIR}${EXAMPLESDIR}
	${INSTALL_DATA} ${WRKSRC}/examples/alldavd.ini \
		${STAGEDIR}${EXAMPLESDIR}/alldavd.ini.sample
	${INSTALL_SCRIPT} ${WRKSRC}/packaging/freebsd/alldavd \
		${STAGEDIR}${PREFIX}/etc/rc.d/alldavd
	${MKDIR} ${STAGEDIR}/var/db/alldav
	${MKDIR} ${STAGEDIR}/var/log
	${TOUCH} ${STAGEDIR}/var/log/alldavd.log
	${TOUCH} ${STAGEDIR}/var/log/alldavd-daemon.log

.include <bsd.port.mk>
