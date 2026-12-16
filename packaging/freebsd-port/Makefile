# alldavd - FreeBSD port skeleton (DESIGN Sec. 12).
#
# Maintainer: Mazen <mazen@illumed.net>
# WWW: https://github.com/rookiejet/alldav

PORTNAME=	alldavd
PORTVERSION=	0.1.0
CATEGORIES=	www
MASTER_SITES=	https://github.com/rookiejet/alldav/releases/download/v${PORTVERSION}/
DISTNAME=	alldav-${PORTVERSION}

MAINTAINER=	mazen@illumed.net
COMMENT=	CalDAV/CardDAV/WebDAV server
WWW=		https://github.com/rookiejet/alldav

LICENSE=	MIT
LICENSE_FILE=	${WRKSRC}/LICENSE

LIB_DEPENDS=	libical.so:devel/libical \
		libldap.so:net/openldap26-client \
		libargon2.so:security/libargon2 \
		libssl.so:security/openssl

USES=		cmake localbase ssl
CMAKE_ARGS=	-DALLDAV_USE_H2O=ON \
		-DALLDAV_BUILD_TESTS=OFF \
		-DALLDAV_BUILD_FUZZ=OFF

OPTIONS_DEFINE=	NEXTCLOUD
OPTIONS_DEFAULT=	NEXTCLOUD
NEXTCLOUD_DESC=	Build libnextcloud (needs OpenSSL libcrypto)
NEXTCLOUD_CMAKE_BOOL=	ALLDAV_USE_NEXTCLOUD

USERS=		alldav
GROUPS=		alldav

post-install:
	${MKDIR} ${STAGEDIR}${PREFIX}/etc/alldav
	${INSTALL_DATA} ${WRKSRC}/examples/alldavd.ini \
		${STAGEDIR}${PREFIX}/etc/alldav/alldavd.ini.sample
	${INSTALL_DATA} ${WRKSRC}/packaging/freebsd/alldavd \
		${STAGEDIR}${PREFIX}/etc/rc.d/alldavd

.include <bsd.port.mk>
