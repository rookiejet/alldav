cmake_minimum_required(VERSION 3.20)
project(alldav VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

option(ALLDAV_BUILD_TESTS "Build unit tests" ON)
option(ALLDAV_BUILD_FUZZ "Build fuzz harnesses (requires Clang libFuzzer)" OFF)
option(ALLDAV_WERROR "Treat warnings as errors" OFF)
option(ALLDAV_SANITIZE "Enable ASan+UBSan" OFF)
option(ALLDAV_USE_H2O "Build with vendored h2o (deps/h2o)" OFF)
# FreeBSD deployments link the base-system OpenSSL only (libssl.so.35
# from /usr/lib): forcing OPENSSL_ROOT_DIR=/usr before the first
# find_package steers every consumer (ours, vendored h2o, picotls)
# to the base headers/libraries, and the configure-time check below
# fails the build if a ports OpenSSL under /usr/local still won.
# The FreeBSD port turns this ON; the redstar jail build uses it too
# so the jail needs no pkg openssl.
option(ALLDAV_OPENSSL_BASE_ONLY "FreeBSD: link only the base-system OpenSSL under /usr (never ports /usr/local)" OFF)

# Strict warnings and sanitizers apply to OUR targets only (per-target
# below): vendored deps/h2o keeps its own flag set, so -Werror never
# breaks the build on upstream conversion warnings.
set(ALLDAV_STRICT_FLAGS -Wall -Wextra -Wpedantic -Wshadow -Wconversion)
if(ALLDAV_WERROR)
  list(APPEND ALLDAV_STRICT_FLAGS -Werror)
endif()
if(ALLDAV_SANITIZE)
  set(ALLDAV_SAN_FLAGS -fsanitize=address,undefined -fno-omit-frame-pointer)
  set(ALLDAV_SAN_LINK -fsanitize=address,undefined)
endif()
function(alldav_harden target)
  target_compile_options(${target} PRIVATE ${ALLDAV_STRICT_FLAGS})
  if(ALLDAV_SANITIZE)
    target_compile_options(${target} PRIVATE ${ALLDAV_SAN_FLAGS})
    target_link_options(${target} PRIVATE ${ALLDAV_SAN_LINK})
  endif()
endfunction()

# Dependencies are probed, not required, at this stage: the daemon parts
# (h2o, ldap, ical) land in later phases. Only what exists is built.
find_package(Threads REQUIRED)

include(GNUInstallDirs)
include(CTest)
include(CheckSymbolExists)
include(CheckIncludeFile)

# Reflink/clone fast path for fs-store file copies (COPY and, later,
# version snapshots): Linux FICLONE ioctl, or copy_file_range(2)
# where available (FreeBSD always may attempt a filesystem clone).
# Both are runtime-optional - the copy falls back to a byte copy on
# any "not supported here" errno - so a missed probe only costs speed.
# Declaration probe, run with the same feature macros the clone
# call sites define (_GNU_SOURCE/_DEFAULT_SOURCE, and crucially
# no _POSIX_C_SOURCE: on FreeBSD __BSD_VISIBLE is 1 only when
# _POSIX_C_SOURCE is undefined, and glibc needs _GNU_SOURCE for
# the declaration), so a hidden declaration cannot produce a
# false positive.
set(CMAKE_REQUIRED_DEFINITIONS "-D_GNU_SOURCE=1 -D_DEFAULT_SOURCE=1")
check_symbol_exists(copy_file_range "unistd.h" ALLDAV_HAVE_COPY_FILE_RANGE)
set(CMAKE_REQUIRED_DEFINITIONS)
check_include_file("linux/fs.h" ALLDAV_HAVE_LINUX_FS_H)
if(ALLDAV_HAVE_LINUX_FS_H)
  check_symbol_exists(FICLONE "linux/fs.h;sys/ioctl.h" ALLDAV_HAVE_FICLONE)
endif()

add_library(alldav-util STATIC
  src/util/buf.c
  src/util/exif.c
  src/util/sha256.c
  src/util/uri.c
)
target_include_directories(alldav-util PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
target_link_libraries(alldav-util PUBLIC Threads::Threads)
alldav_harden(alldav-util)

add_library(davxml STATIC
  src/xml/xml.c
  src/xml/xmlw.c
)
target_include_directories(davxml PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
target_link_libraries(davxml PUBLIC alldav-util)
alldav_harden(davxml)

add_library(vdir STATIC
  src/store/vdir.c
)
target_include_directories(vdir PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
target_link_libraries(vdir PUBLIC alldav-util davxml)
alldav_harden(vdir)

# RFC 4918 lock table (file-backed, flock-guarded).
add_library(lockdav STATIC
  src/lock/lock.c
)
target_include_directories(lockdav PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
target_link_libraries(lockdav PUBLIC alldav-util)
alldav_harden(lockdav)

# Resolve bare pkg-config library names to absolute paths. CMake's
# pkg_check_modules puts -L flags in <mod>_LIBRARY_DIRS and bare
# names in <mod>_LIBRARIES; consuming only the names relies on the
# linker's default search path, which finds /usr/lib on Debian
# but not /usr/local/lib on FreeBSD (ld: unable to find library
# -largon2). Absolute paths link identically everywhere.
function(alldav_resolve_pc_libs prefix)
  set(_resolved "")
  foreach(_lib ${${prefix}_LIBRARIES})
    if(_lib MATCHES "^/")
      list(APPEND _resolved ${_lib})
    else()
      find_library(_alldav_pc_lib NAMES ${_lib}
                   PATHS ${${prefix}_LIBRARY_DIRS} NO_DEFAULT_PATH)
      if(_alldav_pc_lib)
        list(APPEND _resolved ${_alldav_pc_lib})
      else()
        list(APPEND _resolved ${_lib})
      endif()
      unset(_alldav_pc_lib CACHE)
    endif()
  endforeach()
  set(${prefix}_LIBRARIES ${_resolved} PARENT_SCOPE)
endfunction()

# libical (optional but expected): backs libadical. When absent, the
# CalDAV/CardDAV libraries are skipped and core advertises no calendar
# capabilities.
option(ALLDAV_USE_ICAL "Build libadical (needs libical)" ON)
set(ALLDAV_HAVE_ICAL OFF)
if(ALLDAV_USE_ICAL)
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(LIBICAL QUIET libical)
  endif()
  if(NOT LIBICAL_FOUND)
    find_library(LIBICAL_LIB ical)
    find_path(LIBICAL_INCLUDE ical.h PATH_SUFFIXES libical)
    if(LIBICAL_LIB AND LIBICAL_INCLUDE)
      set(LIBICAL_FOUND TRUE)
      set(LIBICAL_INCLUDE_DIRS ${LIBICAL_INCLUDE})
      set(LIBICAL_LIBRARIES ${LIBICAL_LIB})
    endif()
  endif()
  if(LIBICAL_FOUND)
    alldav_resolve_pc_libs(LIBICAL)
    set(ALLDAV_HAVE_ICAL ON)
    add_library(adical STATIC
      src/ical/ical.c
      src/ical/vcard.c
    )
    # pkg-config reports the prefix include dir (/usr/local/include
    # on FreeBSD, /usr/include on Debian) while ical.h itself lives
    # in the libical/ subdirectory; the suffix probe below covers
    # the header location on both layouts.
    target_include_directories(adical PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include> ${LIBICAL_INCLUDE_DIRS} ${LIBICAL_INCLUDE_DIRS}/libical /usr/include/libical)
    target_link_libraries(adical PUBLIC alldav-util ${LIBICAL_LIBRARIES})
    alldav_harden(adical)
  else()
    message(STATUS "libical not found: CalDAV/CardDAV disabled")
  endif()
endif()

# SQLite3 for the full-text search index (FTS5): probe-gated
# like libical. davcore links it when present; without it the
# index is absent, DASL <contains> matches nothing, and every
# other feature is unaffected. FTS5 availability inside the
# library is verified at runtime (compileoption check).
option(ALLDAV_USE_SQLITE3 "Probe libsqlite3 for the search index" ON)
set(ALLDAV_HAVE_SQLITE3 OFF)
if(ALLDAV_USE_SQLITE3)
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(SQLITE3 QUIET sqlite3)
  endif()
  if(NOT SQLITE3_FOUND)
    find_library(SQLITE3_LIB sqlite3)
    find_path(SQLITE3_INCLUDE sqlite3.h)
    if(SQLITE3_LIB AND SQLITE3_INCLUDE)
      set(SQLITE3_FOUND TRUE)
      set(SQLITE3_INCLUDE_DIRS ${SQLITE3_INCLUDE})
      set(SQLITE3_LIBRARIES ${SQLITE3_LIB})
    endif()
  endif()
  if(SQLITE3_FOUND)
    alldav_resolve_pc_libs(SQLITE3)
    set(ALLDAV_HAVE_SQLITE3 ON)
    message(STATUS "search: libsqlite3 found (FTS5 index)")
  else()
    message(STATUS "libsqlite3 not found: full-text search index unavailable")
  endif()
endif()

# Image codecs for the preview helper (docs/thumbnails-design.md
# Sec. 5): probe-gated like libical. The daemon never links these;
# only the alldavd-preview helper does. A missing library degrades
# that format to "unsupported" (the preview route answers 404).
option(ALLDAV_USE_PREVIEW_CODECS "Probe image codecs for alldavd-preview" ON)
set(ALLDAV_HAVE_LIBJPEG OFF)
set(ALLDAV_HAVE_LIBPNG OFF)
set(ALLDAV_HAVE_LIBWEBP OFF)
set(ALLDAV_HAVE_LIBWEBPDEMUX OFF)
set(ALLDAV_HAVE_LIBHEIF OFF)
set(PREVIEW_CODEC_LIBS "")
if(ALLDAV_USE_PREVIEW_CODECS)
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(JPEG QUIET libjpeg)
    pkg_check_modules(PNG QUIET libpng)
    pkg_check_modules(WEBP QUIET libwebp)
    pkg_check_modules(WEBPDEMUX QUIET libwebpdemux)
  endif()
  if(NOT JPEG_FOUND)
    find_library(JPEG_LIB jpeg)
    find_path(JPEG_INCLUDE jpeglib.h)
    if(JPEG_LIB AND JPEG_INCLUDE)
      set(JPEG_FOUND TRUE)
      set(JPEG_INCLUDE_DIRS ${JPEG_INCLUDE})
      set(JPEG_LIBRARIES ${JPEG_LIB})
    endif()
  endif()
  if(JPEG_FOUND)
    alldav_resolve_pc_libs(JPEG)
    set(ALLDAV_HAVE_LIBJPEG ON)
    list(APPEND PREVIEW_CODEC_LIBS ${JPEG_LIBRARIES})
    message(STATUS "preview: libjpeg found")
  else()
    message(STATUS "libjpeg not found: JPEG previews unsupported")
  endif()
  if(NOT PNG_FOUND)
    find_library(PNG_LIB png16 png)
    find_path(PNG_INCLUDE png.h)
    if(PNG_LIB AND PNG_INCLUDE)
      set(PNG_FOUND TRUE)
      set(PNG_INCLUDE_DIRS ${PNG_INCLUDE})
      set(PNG_LIBRARIES ${PNG_LIB})
    endif()
  endif()
  if(PNG_FOUND)
    alldav_resolve_pc_libs(PNG)
    set(ALLDAV_HAVE_LIBPNG ON)
    list(APPEND PREVIEW_CODEC_LIBS ${PNG_LIBRARIES})
    message(STATUS "preview: libpng found")
  else()
    message(STATUS "libpng not found: PNG previews unsupported")
  endif()
  if(NOT WEBP_FOUND)
    find_library(WEBP_LIB webp)
    find_path(WEBP_INCLUDE webp/decode.h)
    if(WEBP_LIB AND WEBP_INCLUDE)
      set(WEBP_FOUND TRUE)
      set(WEBP_INCLUDE_DIRS ${WEBP_INCLUDE})
      set(WEBP_LIBRARIES ${WEBP_LIB})
    endif()
  endif()
  if(WEBP_FOUND)
    alldav_resolve_pc_libs(WEBP)
    set(ALLDAV_HAVE_LIBWEBP ON)
    list(APPEND PREVIEW_CODEC_LIBS ${WEBP_LIBRARIES})
    message(STATUS "preview: libwebp found")
  else()
    message(STATUS "libwebp not found: WebP previews unsupported")
  endif()
  # libwebpdemux: animated WebP first frames (the still decoder
  # rejects ANIM files). Probed independently; without it
  # animated WebPs answer unsupported while stills decode.
  if(NOT WEBPDEMUX_FOUND)
    find_library(WEBPDEMUX_LIB webpdemux)
    find_path(WEBPDEMUX_INCLUDE webp/demux.h)
    if(WEBPDEMUX_LIB AND WEBPDEMUX_INCLUDE)
      set(WEBPDEMUX_FOUND TRUE)
      set(WEBPDEMUX_INCLUDE_DIRS ${WEBPDEMUX_INCLUDE})
      set(WEBPDEMUX_LIBRARIES ${WEBPDEMUX_LIB})
    endif()
  endif()
  if(WEBPDEMUX_FOUND)
    alldav_resolve_pc_libs(WEBPDEMUX)
    set(ALLDAV_HAVE_LIBWEBPDEMUX ON)
    list(APPEND PREVIEW_CODEC_LIBS ${WEBPDEMUX_LIBRARIES})
    message(STATUS "preview: libwebpdemux found (animated WebP)")
  else()
    message(STATUS "libwebpdemux not found: animated WebP unsupported")
  endif()
  # libheif covers HEIF/HEIC (HEVC) and AVIF (AV1) items through
  # one API; the AV1 decoder linkage is libheif's own business
  # (linked aom/dav1d where the port enables them).
  if(PkgConfig_FOUND)
    pkg_check_modules(HEIF QUIET libheif)
  endif()
  if(NOT HEIF_FOUND)
    find_library(HEIF_LIB heif)
    find_path(HEIF_INCLUDE heif/heif.h)
    if(NOT HEIF_INCLUDE)
      find_path(HEIF_INCLUDE libheif/heif.h)
    endif()
    if(HEIF_LIB AND HEIF_INCLUDE)
      set(HEIF_FOUND TRUE)
      set(HEIF_INCLUDE_DIRS ${HEIF_INCLUDE})
      set(HEIF_LIBRARIES ${HEIF_LIB})
    endif()
  endif()
  if(HEIF_FOUND)
    alldav_resolve_pc_libs(HEIF)
    # Some ports' libheif.pc carries no Cflags (the include dir is
    # a default compiler path there); when pkg-config yields no
    # include dirs, fall back to its includedir so the header is
    # findable everywhere.
    if(NOT HEIF_INCLUDE_DIRS AND HEIF_INCLUDEDIR)
      list(APPEND HEIF_INCLUDE_DIRS ${HEIF_INCLUDEDIR})
    endif()
    set(ALLDAV_HAVE_LIBHEIF ON)
    list(APPEND PREVIEW_CODEC_LIBS ${HEIF_LIBRARIES})
    message(STATUS "preview: libheif found (HEIF/AVIF)")
  else()
    message(STATUS "libheif not found: HEIF/AVIF previews unsupported")
  endif()
endif()

# alldavd-preview: one-shot decode helper, spawned per cache miss
# over a socketpair (docs/thumbnails-design.md Sec. 5.1). Always
# built; without codecs it answers "unsupported" for everything.
add_executable(alldavd-preview src/preview/preview_helper.c)
if(ALLDAV_HAVE_LIBJPEG OR ALLDAV_HAVE_LIBPNG OR ALLDAV_HAVE_LIBWEBP OR ALLDAV_HAVE_LIBWEBPDEMUX OR
   ALLDAV_HAVE_LIBHEIF)
  target_link_libraries(alldavd-preview PRIVATE ${PREVIEW_CODEC_LIBS} m)
endif()
if(ALLDAV_HAVE_LIBHEIF)
  target_compile_definitions(alldavd-preview PRIVATE ALLDAV_HAVE_LIBHEIF=1)
  target_include_directories(alldavd-preview PRIVATE ${HEIF_INCLUDE_DIRS})
endif()
if(ALLDAV_HAVE_LIBJPEG)
  target_compile_definitions(alldavd-preview PRIVATE ALLDAV_HAVE_LIBJPEG=1)
  target_include_directories(alldavd-preview PRIVATE ${JPEG_INCLUDE_DIRS})
endif()
if(ALLDAV_HAVE_LIBPNG)
  target_compile_definitions(alldavd-preview PRIVATE ALLDAV_HAVE_LIBPNG=1)
  target_include_directories(alldavd-preview PRIVATE ${PNG_INCLUDE_DIRS})
endif()
if(ALLDAV_HAVE_LIBWEBP)
  target_compile_definitions(alldavd-preview PRIVATE ALLDAV_HAVE_LIBWEBP=1)
  target_include_directories(alldavd-preview PRIVATE ${WEBP_INCLUDE_DIRS})
endif()
if(ALLDAV_HAVE_LIBWEBPDEMUX)
  target_compile_definitions(alldavd-preview PRIVATE ALLDAV_HAVE_LIBWEBPDEMUX=1)
  target_include_directories(alldavd-preview PRIVATE ${WEBPDEMUX_INCLUDE_DIRS})
endif()
alldav_harden(alldavd-preview)
if(ALLDAV_BUILD_TESTS)
  add_test(NAME preview-helper COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/tests/interop/preview_helper_smoke.py $<TARGET_FILE:alldavd-preview>)
endif()

if(ALLDAV_BUILD_TESTS)
  enable_testing()
  add_executable(test-util tests/unit/test_util.c)
  target_link_libraries(test-util PRIVATE alldav-util)
alldav_harden(test-util)
  add_test(NAME util COMMAND test-util)

  add_executable(test-lock tests/unit/test_lock.c)
  target_link_libraries(test-lock PRIVATE lockdav)
alldav_harden(test-lock)
  add_test(NAME lock COMMAND test-lock)

  add_executable(test-xml tests/unit/test_xml.c)
  target_link_libraries(test-xml PRIVATE davxml)
alldav_harden(test-xml)
  add_test(NAME xml COMMAND test-xml)

  add_executable(test-vdir tests/unit/test_vdir.c)
  target_link_libraries(test-vdir PRIVATE vdir)
alldav_harden(test-vdir)
  add_test(NAME vdir COMMAND test-vdir
           WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR})

  if(ALLDAV_HAVE_ICAL)
    add_executable(test-adical tests/unit/test_adical.c)
    target_link_libraries(test-adical PRIVATE adical)
    alldav_harden(test-adical)
    add_test(NAME adical COMMAND test-adical)
  endif()
endif()

if(ALLDAV_BUILD_FUZZ)
  add_executable(fuzz-xml tests/fuzz/fuzz_xml.c)
  target_link_libraries(fuzz-xml PRIVATE davxml)
alldav_harden(fuzz-xml)
  target_compile_options(fuzz-xml PRIVATE -fsanitize=fuzzer,address)
  target_link_options(fuzz-xml PRIVATE -fsanitize=fuzzer,address)

  add_executable(fuzz-uri tests/fuzz/fuzz_uri.c)
  target_link_libraries(fuzz-uri PRIVATE alldav-util)
alldav_harden(fuzz-uri)
  target_compile_options(fuzz-uri PRIVATE -fsanitize=fuzzer,address)
  target_link_options(fuzz-uri PRIVATE -fsanitize=fuzzer,address)

  add_executable(fuzz-exif tests/fuzz/fuzz_exif.c)
  target_link_libraries(fuzz-exif PRIVATE alldav-util)
alldav_harden(fuzz-exif)
  target_compile_options(fuzz-exif PRIVATE -fsanitize=fuzzer,address)
  target_link_options(fuzz-exif PRIVATE -fsanitize=fuzzer,address)
endif()

# ---- libdavcore (transport-independent DAV engine + stores) ----
add_library(davcore STATIC
  src/core/dav.c
  src/core/report.c
  src/core/search.c
  src/search/search_index.c
  src/core/queries.c
  src/core/locking.c
  src/store/fs.c
)
if(ALLDAV_HAVE_ICAL)
  target_link_libraries(davcore PUBLIC adical)
  target_compile_definitions(davcore PRIVATE ALLDAV_HAVE_ICAL=1)
endif()
if(ALLDAV_HAVE_COPY_FILE_RANGE)
  target_compile_definitions(davcore PRIVATE ALLDAV_HAVE_COPY_FILE_RANGE=1)
endif()
if(ALLDAV_HAVE_FICLONE)
  target_compile_definitions(davcore PRIVATE ALLDAV_HAVE_FICLONE=1)
endif()
target_include_directories(davcore PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
target_link_libraries(davcore PUBLIC alldav-util davxml vdir lockdav)
if(ALLDAV_HAVE_SQLITE3)
  target_link_libraries(davcore PUBLIC ${SQLITE3_LIBRARIES})
  target_compile_definitions(davcore PRIVATE ALLDAV_HAVE_SQLITE3=1)
  target_include_directories(davcore PRIVATE ${SQLITE3_INCLUDE_DIRS})
endif()
alldav_harden(davcore)

# ---- OpenSSL resolution (every consumer shares this find) ----
# Must run before any other find_package(OpenSSL): vendored h2o and
# picotls do their own finds later and reuse these cached results.
if(ALLDAV_OPENSSL_BASE_ONLY)
  if(NOT CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
    message(FATAL_ERROR "ALLDAV_OPENSSL_BASE_ONLY is FreeBSD-only (base OpenSSL under /usr); configure without it on this platform")
  endif()
  set(OPENSSL_ROOT_DIR "/usr" CACHE PATH "OpenSSL root (forced by ALLDAV_OPENSSL_BASE_ONLY)" FORCE)
endif()
find_package(OpenSSL QUIET)
if(ALLDAV_OPENSSL_BASE_ONLY AND OpenSSL_FOUND)
  foreach(_ssl_check_var OPENSSL_INCLUDE_DIR OPENSSL_SSL_LIBRARY OPENSSL_CRYPTO_LIBRARY)
    set(_ssl_path "${${_ssl_check_var}}")
    if(_ssl_path AND _ssl_path MATCHES "^/usr/local/")
      message(FATAL_ERROR "ALLDAV_OPENSSL_BASE_ONLY: ${_ssl_check_var}=${_ssl_path} is under /usr/local (ports OpenSSL); refusing to link it - expected the base-system OpenSSL under /usr")
    endif()
  endforeach()
  foreach(_ssl_target OpenSSL::SSL OpenSSL::Crypto)
    if(TARGET ${_ssl_target})
      get_target_property(_ssl_loc ${_ssl_target} IMPORTED_LOCATION)
      if(_ssl_loc AND _ssl_loc MATCHES "^/usr/local/")
        message(FATAL_ERROR "ALLDAV_OPENSSL_BASE_ONLY: ${_ssl_target} resolves to ${_ssl_loc} under /usr/local (ports OpenSSL); refusing to link it - expected the base-system OpenSSL under /usr")
      endif()
    endif()
  endforeach()
  message(STATUS "OpenSSL base-only: ${OPENSSL_SSL_LIBRARY} / ${OPENSSL_CRYPTO_LIBRARY} (${OPENSSL_VERSION})")
endif()

# ---- libdavauth app-password backend (needs libargon2) ----
# Argon2id credential store (DESIGN Sec. 11.1). Optional like
# libnextcloud: without libargon2 the daemon refuses app-password
# configs at serve time instead of silently ignoring them.
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
  pkg_check_modules(LIBARGON2 QUIET libargon2)
endif()
if(NOT LIBARGON2_FOUND)
  find_library(LIBARGON2_LIB argon2)
  find_path(LIBARGON2_INCLUDE argon2.h)
  if(LIBARGON2_LIB AND LIBARGON2_INCLUDE)
    set(LIBARGON2_FOUND TRUE)
    set(LIBARGON2_INCLUDE_DIRS ${LIBARGON2_INCLUDE})
    set(LIBARGON2_LIBRARIES ${LIBARGON2_LIB})
  endif()
endif()
if(LIBARGON2_FOUND)
  alldav_resolve_pc_libs(LIBARGON2)
endif()
option(ALLDAV_USE_APP_PASSWORDS "Build app-password auth (needs libargon2)" ON)
if(ALLDAV_USE_APP_PASSWORDS AND LIBARGON2_FOUND)
  set(ALLDAV_HAVE_ARGON2 ON CACHE BOOL "" FORCE)
else()
  set(ALLDAV_HAVE_ARGON2 OFF CACHE BOOL "" FORCE)
  message(STATUS "libargon2 not found or ALLDAV_USE_APP_PASSWORDS=OFF: app passwords disabled")
endif()

# ---- libdavauth LDAP backend (needs libldap, DESIGN Sec. 11.1) ----
# Manual detection (FindLDAP is module-optional across CMake versions):
# need ldap+lber headers and libraries.
find_path(LDAP_INCLUDE_DIR ldap.h)
find_path(LBER_INCLUDE_DIR lber.h)
find_library(LDAP_LIBRARY ldap)
find_library(LBER_LIBRARY lber)
option(ALLDAV_USE_LDAP "Build LDAP auth backend (needs libldap)" ON)
if(ALLDAV_USE_LDAP AND LDAP_INCLUDE_DIR AND LBER_INCLUDE_DIR AND LDAP_LIBRARY AND LBER_LIBRARY)
  set(ALLDAV_HAVE_LDAP ON CACHE BOOL "" FORCE)
  if(NOT TARGET LDAP::LDAP)
    add_library(LDAP::LDAP UNKNOWN IMPORTED)
    set_target_properties(LDAP::LDAP PROPERTIES
      IMPORTED_LOCATION ${LDAP_LIBRARY}
      INTERFACE_INCLUDE_DIRECTORIES "${LDAP_INCLUDE_DIR};${LBER_INCLUDE_DIR}"
      INTERFACE_LINK_LIBRARIES ${LBER_LIBRARY})
  endif()
else()
  set(ALLDAV_HAVE_LDAP OFF CACHE BOOL "" FORCE)
  message(STATUS "libldap not found or ALLDAV_USE_LDAP=OFF: LDAP auth disabled")
endif()

# libdavauth (davappauth) exists when either backend is built.
if(ALLDAV_HAVE_ARGON2 OR ALLDAV_HAVE_LDAP)
  set(DAVAPPAUTH_SOURCES "")
  if(ALLDAV_HAVE_ARGON2)
    list(APPEND DAVAPPAUTH_SOURCES src/auth/app_password.c)
  endif()
  if(ALLDAV_HAVE_LDAP)
    list(APPEND DAVAPPAUTH_SOURCES src/auth/ldap.c)
  endif()
  add_library(davappauth STATIC ${DAVAPPAUTH_SOURCES})
  target_include_directories(davappauth PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
  find_package(Threads QUIET)
  target_link_libraries(davappauth PUBLIC alldav-util)
  if(Threads_FOUND)
    target_link_libraries(davappauth PUBLIC Threads::Threads)
  endif()
  if(ALLDAV_HAVE_ARGON2)
    target_include_directories(davappauth PUBLIC ${LIBARGON2_INCLUDE_DIRS})
    target_link_libraries(davappauth PUBLIC ${LIBARGON2_LIBRARIES})
  endif()
  if(ALLDAV_HAVE_LDAP)
    find_package(OpenSSL QUIET)
    target_link_libraries(davappauth PUBLIC LDAP::LDAP OpenSSL::Crypto)
  endif()
  alldav_harden(davappauth)
endif()

# ---- libnextcloud (Nextcloud Tier-1 file sync, DESIGN s10) ----
# Optional mount-scoped wrapper library. Built and linked into the test
# adapters so ALLDAV_NEXTCLOUD=1 can enable /remote.php/dav file sync in
# front of whichever store (fs or vdir) the adapter opened.
find_package(OpenSSL QUIET)
option(ALLDAV_USE_NEXTCLOUD "Build libnextcloud (needs OpenSSL libcrypto)" ON)
if(ALLDAV_USE_NEXTCLOUD AND OpenSSL_FOUND)
  set(ALLDAV_HAVE_NEXTCLOUD ON CACHE BOOL "" FORCE)
  add_library(nextcloud STATIC
    src/nextcloud/nextcloud.c
    src/nextcloud/publiclinks.c
    src/nextcloud/loginflow.c
  )
  if(ALLDAV_HAVE_ARGON2)
    target_link_libraries(nextcloud PUBLIC davappauth)
    target_compile_definitions(nextcloud PRIVATE ALLDAV_HAVE_ARGON2=1)
  endif()
  target_include_directories(nextcloud PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
  target_link_libraries(nextcloud PUBLIC davcore OpenSSL::Crypto)
  target_compile_definitions(nextcloud PRIVATE ALLDAV_HAVE_LIBCRYPTO=1)
  # Version snapshots clone through the same reflink fast path as
  # the fs store (FICLONE where available, copy_file_range else).
  if(ALLDAV_HAVE_FICLONE)
    target_compile_definitions(nextcloud PRIVATE ALLDAV_HAVE_FICLONE=1)
  endif()
  if(ALLDAV_HAVE_COPY_FILE_RANGE)
    target_compile_definitions(nextcloud PRIVATE ALLDAV_HAVE_COPY_FILE_RANGE=1)
  endif()
  # Bulk-upload part cap (parts per request, default 2048 in
  # nextcloud.c). ALLDAV_BULK_MAX_PARTS overrides it; when tests
  # are built the lib compiles with a small cap so the unit suite
  # can exercise the limit path without a huge fixture.
  if(DEFINED ALLDAV_BULK_MAX_PARTS)
    target_compile_definitions(nextcloud PRIVATE NC_BULK_MAX_PARTS=${ALLDAV_BULK_MAX_PARTS})
  elseif(ALLDAV_BUILD_TESTS)
    target_compile_definitions(nextcloud PRIVATE NC_BULK_MAX_PARTS=8)
  endif()
  alldav_harden(nextcloud)
else()
  set(ALLDAV_HAVE_NEXTCLOUD OFF CACHE BOOL "" FORCE)
  message(STATUS "libcrypto not found or ALLDAV_USE_NEXTCLOUD=OFF: libnextcloud disabled")
endif()

# ---- fuzz harnesses needing the core libraries (DESIGN Sec. 14) ----
if(ALLDAV_BUILD_FUZZ)
  macro(alldav_fuzz_target name src)
    add_executable(${name} ${src})
    alldav_harden(${name})
    target_compile_options(${name} PRIVATE -fsanitize=fuzzer,address)
    target_link_options(${name} PRIVATE -fsanitize=fuzzer,address)
  endmacro()

  alldav_fuzz_target(fuzz-ifheader tests/fuzz/fuzz_ifheader.c)
  target_link_libraries(fuzz-ifheader PRIVATE davcore)
  target_include_directories(fuzz-ifheader PRIVATE src/core)

  if(ALLDAV_HAVE_ICAL)
    alldav_fuzz_target(fuzz-ical tests/fuzz/fuzz_ical.c)
    target_link_libraries(fuzz-ical PRIVATE adical)
    alldav_fuzz_target(fuzz-vcard tests/fuzz/fuzz_vcard.c)
    target_link_libraries(fuzz-vcard PRIVATE adical)
  endif()

  alldav_fuzz_target(fuzz-synctoken tests/fuzz/fuzz_synctoken.c)
  target_link_libraries(fuzz-synctoken PRIVATE vdir)
  target_include_directories(fuzz-synctoken PRIVATE src/store)

  if(ALLDAV_HAVE_NEXTCLOUD)
    alldav_fuzz_target(fuzz-chunk tests/fuzz/fuzz_chunk.c)
    target_link_libraries(fuzz-chunk PRIVATE nextcloud)
  endif()
endif()

# ---- libdavconfig (strict INI config, DESIGN Sec. 12) ----
add_library(davconfig STATIC
  src/config/config.c
)
target_include_directories(davconfig PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
target_link_libraries(davconfig PUBLIC alldav-util)
alldav_harden(davconfig)

if(ALLDAV_BUILD_TESTS AND ALLDAV_HAVE_ARGON2)
  add_executable(test-app_password tests/unit/test_app_password.c)
  target_link_libraries(test-app_password PRIVATE davappauth)
alldav_harden(test-app_password)
  add_test(NAME app_password COMMAND test-app_password)
endif()

if(ALLDAV_BUILD_TESTS AND ALLDAV_HAVE_LDAP)
  add_executable(test-ldap tests/unit/test_ldap.c)
  target_link_libraries(test-ldap PRIVATE davappauth)
alldav_harden(test-ldap)
  # The fixture script path is handed through the environment by
  # the gate/CI working directory (repo root); ctest alone falls
  # back to the source-relative path resolved at configure time.
  add_test(NAME ldap COMMAND test-ldap
           WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
endif()

if(ALLDAV_BUILD_TESTS)
  add_executable(test-config tests/unit/test_config.c)
  target_link_libraries(test-config PRIVATE davconfig)
  # deterministic read() failure injection for the secret-loader
  # EINTR/error arms (see __wrap_read in the test)
  if(NOT APPLE)
    target_link_options(test-config PRIVATE -Wl,--wrap=read)
  endif()
alldav_harden(test-config)
  add_test(NAME config COMMAND test-config)
endif()

add_executable(alldavd-standalone src/server/standalone.c)
target_link_libraries(alldavd-standalone PRIVATE davcore)
if(ALLDAV_HAVE_NEXTCLOUD)
  target_link_libraries(alldavd-standalone PRIVATE nextcloud)
  target_compile_definitions(alldavd-standalone PRIVATE ALLDAV_HAVE_LIBCRYPTO=1)
endif()
alldav_harden(alldavd-standalone)

if(ALLDAV_BUILD_TESTS)
  add_executable(test-auth-backoff tests/unit/test_auth_backoff.c)
  target_include_directories(test-auth-backoff PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/server)
alldav_harden(test-auth-backoff)
  add_test(NAME auth-backoff COMMAND test-auth-backoff)
endif()

if(ALLDAV_BUILD_TESTS AND ALLDAV_HAVE_NEXTCLOUD)
  add_executable(test-nextcloud tests/unit/test_nextcloud.c)
  target_link_libraries(test-nextcloud PRIVATE nextcloud)
  # the preview success-path unit test spawns the real helper;
  # gate each seed format on the codec the build actually probed
  if(ALLDAV_HAVE_LIBJPEG)
    target_compile_definitions(test-nextcloud PRIVATE ALLDAV_TEST_PREVIEW_JPEG=1)
  endif()
  if(ALLDAV_HAVE_LIBPNG)
    target_compile_definitions(test-nextcloud PRIVATE ALLDAV_TEST_PREVIEW_PNG=1)
  endif()
  if(ALLDAV_HAVE_SQLITE3)
    target_compile_definitions(test-nextcloud PRIVATE ALLDAV_HAVE_SQLITE3=1)
  endif()
alldav_harden(test-nextcloud)
  add_test(NAME nextcloud COMMAND test-nextcloud WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR})
endif()

option(ALLDAV_BUILD_BENCH "Build micro-benchmarks" OFF)
if(ALLDAV_BUILD_BENCH)
  add_executable(bench-dav tests/bench/bench_dav.c)
  target_link_libraries(bench-dav PRIVATE davcore)
alldav_harden(bench-dav)
  if(ALLDAV_HAVE_NEXTCLOUD)
    add_executable(bench-activity tests/bench/bench_activity.c)
    target_link_libraries(bench-activity PRIVATE nextcloud)
alldav_harden(bench-activity)
  endif()
endif()

if(ALLDAV_BUILD_TESTS)
  add_executable(test-dav tests/unit/test_dav.c)
  target_link_libraries(test-dav PRIVATE davcore)
  if(ALLDAV_HAVE_SQLITE3)
    target_compile_definitions(test-dav PRIVATE ALLDAV_HAVE_SQLITE3=1)
  endif()
alldav_harden(test-dav)
  add_test(NAME dav COMMAND test-dav WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR})
endif()

# ---- vendored h2o (libh2o-evloop) ----
# deps/h2o is a full h2o checkout (submodules initialised by the operator).
# We build only the library targets; the standalone h2o binary, mruby and
# optional features stay off. The evloop flavour avoids a libuv dependency
# and matches the standalone server's runtime.
if(ALLDAV_USE_H2O)
  if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/deps/h2o/CMakeLists.txt")
    message(FATAL_ERROR "ALLDAV_USE_H2O=ON but deps/h2o not found; clone --recurse-submodules https://github.com/h2o/h2o deps/h2o")
  endif()
  set(WITH_MRUBY OFF CACHE BOOL "" FORCE)
  set(WITH_CCACHE OFF CACHE BOOL "" FORCE)
  set(WITH_BROTLI OFF CACHE BOOL "" FORCE)
  set(WITH_ZSTD OFF CACHE BOOL "" FORCE)
  set(WITHOUT_LIBS OFF CACHE BOOL "" FORCE)
  set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
  add_subdirectory(deps/h2o EXCLUDE_FROM_ALL)
  # h2o's CMake creates targets h2o, libh2o, libh2o-evloop; link the evloop one.
  # libdavh2o: the h2o adapter as a library (DESIGN Sec. 4), shared
  # by the test adapter binary and the alldavd daemon.
  add_library(davh2o STATIC
    src/server/davh2o.c
  )
  target_include_directories(davh2o PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
  find_package(Threads QUIET)
  target_link_libraries(davh2o PUBLIC davcore libh2o-evloop OpenSSL::SSL OpenSSL::Crypto)
  if(Threads_FOUND)
    target_link_libraries(davh2o PUBLIC Threads::Threads)
  endif()
  if(ALLDAV_HAVE_ARGON2 OR ALLDAV_HAVE_LDAP)
    target_link_libraries(davh2o PUBLIC davappauth)
  endif()
  if(ALLDAV_HAVE_ARGON2)
    target_compile_definitions(davh2o PRIVATE ALLDAV_HAVE_ARGON2=1)
  endif()
  if(ALLDAV_HAVE_LDAP)
    target_compile_definitions(davh2o PRIVATE ALLDAV_HAVE_LDAP=1)
  endif()
  if(ALLDAV_HAVE_NEXTCLOUD)
    target_link_libraries(davh2o PUBLIC nextcloud)
    target_compile_definitions(davh2o PRIVATE ALLDAV_HAVE_LIBCRYPTO=1)
  endif()
  target_compile_definitions(davh2o PRIVATE H2O_USE_LIBUV=0)
  target_include_directories(davh2o SYSTEM PRIVATE deps/h2o/include deps/h2o/deps/picotls/include deps/h2o/deps/quicly/include)
  alldav_harden(davh2o)

  add_executable(alldavd-h2o src/server/h2o_adapter.c)
  target_link_libraries(alldavd-h2o PRIVATE davh2o)
  target_compile_definitions(alldavd-h2o PRIVATE H2O_USE_LIBUV=0)
  target_include_directories(alldavd-h2o SYSTEM PRIVATE deps/h2o/include deps/h2o/deps/picotls/include deps/h2o/deps/quicly/include)
  alldav_harden(alldavd-h2o)

  # alldavd: production daemon entry point (slice 1: strict config +
  # plain-HTTP loopback serving via libdavh2o; TLS/pools/auth later).
  add_executable(alldavd src/server/main.c)
  target_link_libraries(alldavd PRIVATE davh2o davconfig)
  if(ALLDAV_HAVE_ARGON2)
    target_compile_definitions(alldavd PRIVATE ALLDAV_HAVE_ARGON2=1)
  endif()
  if(ALLDAV_HAVE_LDAP)
    target_compile_definitions(alldavd PRIVATE ALLDAV_HAVE_LDAP=1)
  endif()
  if(ALLDAV_HAVE_NEXTCLOUD)
    target_compile_definitions(alldavd PRIVATE ALLDAV_HAVE_LIBCRYPTO=1)
  endif()
  alldav_harden(alldavd)
  target_compile_definitions(alldavd-h2o PRIVATE H2O_USE_LIBUV=0)
  target_include_directories(alldavd-h2o SYSTEM PRIVATE deps/h2o/include deps/h2o/deps/picotls/include deps/h2o/deps/quicly/include)
alldav_harden(alldavd-h2o)
endif()

# ---- man pages (markdown sources via lowdown, when available) ----
# The markdown in man/ is the source of truth; lowdown renders roff
# (man(1) output) at build time. Without lowdown the pages are
# skipped with a warning, not an error: docs must never break builds.
option(ALLDAV_BUILD_MAN "Build man pages from man/*.md (needs lowdown)" ON)
if(ALLDAV_BUILD_MAN)
  find_program(LOWDOWN lowdown)
  find_program(AWKPROG awk)
  if(LOWDOWN AND AWKPROG)
    foreach(page alldavd-standalone alldavd-h2o alldavd alldav-admin)
      string(TOUPPER ${page} page_upper)
      add_custom_command(
        OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/man/${page}.1
        COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_CURRENT_BINARY_DIR}/man
        COMMAND ${LOWDOWN} -t man
                ${CMAKE_CURRENT_SOURCE_DIR}/man/${page}.md
                -o ${CMAKE_CURRENT_BINARY_DIR}/man/${page}.1.raw
        COMMAND ${AWKPROG} -v name=${page_upper}
                -f ${CMAKE_CURRENT_SOURCE_DIR}/cmake/man-postprocess.awk
                ${CMAKE_CURRENT_BINARY_DIR}/man/${page}.1.raw
                > ${CMAKE_CURRENT_BINARY_DIR}/man/${page}.1.tmp
        COMMAND ${CMAKE_COMMAND} -E rename
                ${CMAKE_CURRENT_BINARY_DIR}/man/${page}.1.tmp
                ${CMAKE_CURRENT_BINARY_DIR}/man/${page}.1
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/man/${page}.md
                ${CMAKE_CURRENT_SOURCE_DIR}/cmake/man-postprocess.awk
        COMMENT "man ${page}.1 (lowdown)"
        VERBATIM)
      list(APPEND ALLDAV_MAN_OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/man/${page}.1)
    endforeach()
    add_custom_target(man ALL DEPENDS ${ALLDAV_MAN_OUTPUT})
    install(FILES ${CMAKE_CURRENT_BINARY_DIR}/man/alldavd.1
                  ${CMAKE_CURRENT_BINARY_DIR}/man/alldav-admin.1
            DESTINATION ${CMAKE_INSTALL_MANDIR}/man1
            COMPONENT runtime)
    install(FILES ${CMAKE_CURRENT_BINARY_DIR}/man/alldavd-h2o.1
                  ${CMAKE_CURRENT_BINARY_DIR}/man/alldavd-standalone.1
            DESTINATION ${CMAKE_INSTALL_MANDIR}/man1
            COMPONENT dev)
  else()
    message(WARNING "lowdown/awk not found: man pages not built (sources in man/)")
  endif()
endif()

# ---- packaging examples (systemd unit, FreeBSD rc.d script) ----
# Written ahead against DESIGN Sec. 12 for the production daemon;
# installed as documentation/examples, never auto-enabled.
option(ALLDAV_INSTALL_PACKAGING "Install packaging examples" ON)
if(ALLDAV_INSTALL_PACKAGING)
  install(FILES ${CMAKE_CURRENT_BINARY_DIR}/packaging/alldavd.service
          DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/alldav/examples/systemd
          COMPONENT dev)
  install(FILES packaging/freebsd/alldavd
          DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/alldav/examples/freebsd
          PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE WORLD_READ WORLD_EXECUTE
          COMPONENT dev)
endif()

# ---- deployment payload (packaged installs, DESIGN Sec. 12) ----
# Service assets for packaged installs: default config, systemd unit
# (real install enabled; the doc copy above stays an example),
# sysusers/tmpfiles provisioning, preset (disabled by default) and a
# logrotate snippet. Paths are substituted at configure time so the
# unit ExecStart always matches CMAKE_INSTALL_BINDIR. Runtime files
# carry COMPONENT runtime so CPack below ships the daemon payload
# without the development libraries.
# Packaged installs put config under /etc regardless of prefix
# layout conventions (CMAKE_INSTALL_SYSCONFDIR defaults to
# <prefix>/etc, which would nest it as /usr/etc for /usr builds).
if(ALLDAV_PACKAGING AND NOT CMAKE_INSTALL_SYSCONFDIR)
  set(CMAKE_INSTALL_SYSCONFDIR "/etc")
endif()
set(ALLDAV_STATE_DIR "/var/lib/alldav" CACHE PATH "alldavd state/storage directory")
set(ALLDAV_LOG_DIR "/var/log/alldav" CACHE PATH "alldavd log directory")
configure_file(packaging/systemd/alldavd.service.in
               ${CMAKE_CURRENT_BINARY_DIR}/packaging/alldavd.service @ONLY)
configure_file(packaging/alldavd.ini.in
               ${CMAKE_CURRENT_BINARY_DIR}/packaging/alldavd.ini @ONLY)
configure_file(packaging/sysusers.d/alldav.conf.in
               ${CMAKE_CURRENT_BINARY_DIR}/packaging/sysusers.d/alldav.conf @ONLY)
configure_file(packaging/tmpfiles.d/alldav.conf.in
               ${CMAKE_CURRENT_BINARY_DIR}/packaging/tmpfiles.d/alldav.conf @ONLY)
configure_file(packaging/logrotate/alldavd.in
               ${CMAKE_CURRENT_BINARY_DIR}/packaging/logrotate/alldavd @ONLY)
option(ALLDAV_INSTALL_SERVICE "Install systemd service assets" ON)
if(ALLDAV_INSTALL_SERVICE AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
  install(FILES ${CMAKE_CURRENT_BINARY_DIR}/packaging/alldavd.service
          DESTINATION ${CMAKE_INSTALL_LIBDIR}/systemd/system
          COMPONENT runtime)
  install(FILES ${CMAKE_CURRENT_BINARY_DIR}/packaging/sysusers.d/alldav.conf
          DESTINATION ${CMAKE_INSTALL_LIBDIR}/sysusers.d
          COMPONENT runtime)
  install(FILES ${CMAKE_CURRENT_BINARY_DIR}/packaging/tmpfiles.d/alldav.conf
          DESTINATION ${CMAKE_INSTALL_LIBDIR}/tmpfiles.d
          COMPONENT runtime)
  install(FILES packaging/systemd/alldavd.preset
          DESTINATION ${CMAKE_INSTALL_LIBDIR}/systemd/system-preset
          COMPONENT runtime)
  install(FILES ${CMAKE_CURRENT_BINARY_DIR}/packaging/logrotate/alldavd
          DESTINATION ${CMAKE_INSTALL_DATADIR}/logrotate.d RENAME alldav
          COMPONENT runtime)
  install(FILES ${CMAKE_CURRENT_BINARY_DIR}/packaging/alldavd.ini
          DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/alldav RENAME alldavd.ini
          COMPONENT runtime)
endif()

# ---- alldav-admin (credential administration) ----
if(ALLDAV_HAVE_ARGON2)
  add_executable(alldav-admin tools/alldav-admin.c)
  target_link_libraries(alldav-admin PRIVATE davappauth nextcloud)
  alldav_harden(alldav-admin)
endif()

# ---- install: libraries, headers, daemon, package config ----
# The eight first-party libraries are static archives; VERSION on
# them is recorded in the package config (and names the .pc-style
# exports for future shared builds). Install is opt-in per target
# so partial builds (e.g. the standalone test adapter) still work.
option(ALLDAV_INSTALL "Install libraries, headers and daemon" ON)
if(ALLDAV_INSTALL)
  include(GNUInstallDirs)
  include(CMakePackageConfigHelpers)
  set(ALLDAV_INSTALL_TARGETS
      alldav-util davxml vdir lockdav davconfig)
  if(TARGET adical)
    list(APPEND ALLDAV_INSTALL_TARGETS adical)
  endif()
  if(TARGET davcore)
    list(APPEND ALLDAV_INSTALL_TARGETS davcore)
  endif()
  if(TARGET davappauth)
    list(APPEND ALLDAV_INSTALL_TARGETS davappauth)
  endif()
  if(TARGET nextcloud)
    list(APPEND ALLDAV_INSTALL_TARGETS nextcloud)
  endif()
  # davh2o is deliberately not exported: it PUBLIC-links the
  # vendored libh2o-evloop target, which cannot join this export
  # set. Downstream consumers link the daemon binaries instead;
  # revisit if a shared-library build ever vendors h2o properly.
  foreach(_t IN LISTS ALLDAV_INSTALL_TARGETS)
    set_target_properties(${_t} PROPERTIES VERSION ${PROJECT_VERSION}
                                           SOVERSION ${PROJECT_VERSION_MAJOR})
  endforeach()
  install(TARGETS ${ALLDAV_INSTALL_TARGETS}
          EXPORT alldav-targets
          ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
          LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
          RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
          INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
          COMPONENT dev)
  install(DIRECTORY include/alldav
          DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
          COMPONENT dev
          FILES_MATCHING PATTERN "*.h")
  if(TARGET alldavd)
    install(TARGETS alldavd RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
            COMPONENT runtime)
  endif()
  if(TARGET alldavd-h2o)
    install(TARGETS alldavd-h2o RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
            COMPONENT dev)
  endif()
  if(TARGET alldavd-standalone)
    install(TARGETS alldavd-standalone RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
            COMPONENT dev)
  endif()
  if(TARGET alldav-admin)
    install(TARGETS alldav-admin RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
            COMPONENT runtime)
  endif()
  if(TARGET alldavd-preview)
    install(TARGETS alldavd-preview RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
            COMPONENT runtime)
  endif()
  install(FILES LICENSE README.md
          DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/alldav
          COMPONENT dev)
  install(EXPORT alldav-targets
          FILE alldav-targets.cmake
          NAMESPACE alldav::
          DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/alldav
          COMPONENT dev)
  configure_package_config_file(
      ${CMAKE_CURRENT_SOURCE_DIR}/cmake/alldav-config.cmake.in
      ${CMAKE_CURRENT_BINARY_DIR}/alldav-config.cmake
      INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/alldav)
  write_basic_package_version_file(
      ${CMAKE_CURRENT_BINARY_DIR}/alldav-config-version.cmake
      VERSION ${PROJECT_VERSION}
      COMPATIBILITY SameMajorVersion)
  install(FILES ${CMAKE_CURRENT_BINARY_DIR}/alldav-config.cmake
                ${CMAKE_CURRENT_BINARY_DIR}/alldav-config-version.cmake
          DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/alldav
          COMPONENT dev)
endif()

# ---- source/binary packaging (CPack DEB/RPM, DESIGN Sec. 12) ----
# Opt-in: ALLDAV_PACKAGING=ON. The runtime generators ship only the
# `runtime` component (daemon + admin tool, man pages, config and
# service assets); the development libraries/headers install
# separately via the default component. Dependencies mirror the
# feature probes above, so a build without libical simply omits it.
option(ALLDAV_PACKAGING "Configure CPack DEB/RPM packaging" OFF)
if(ALLDAV_PACKAGING)
  set(CPACK_PACKAGE_NAME "alldavd")
  set(CPACK_PACKAGE_VENDOR "alldav project")
  set(CPACK_PACKAGE_CONTACT "Mazen <mazen@illumed.net>")
  set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "CalDAV/CardDAV/WebDAV server")
  set(CPACK_PACKAGE_DESCRIPTION "alldav (alldavd) is a CalDAV, CardDAV and WebDAV server in C, built on libh2o, with LDAP and app-password auth backends and optional Nextcloud-compatible DAV extensions. This package installs the production daemon (alldavd) and the alldav-admin credential tool; it is disabled by default and binds loopback until configured.")
  set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
  set(CPACK_PACKAGE_FILE_NAME "alldavd-${PROJECT_VERSION}-${CMAKE_SYSTEM_PROCESSOR}")
  set(CPACK_DEBIAN_PACKAGE_SECTION "web")
  set(CPACK_DEBIAN_PACKAGE_PRIORITY "optional")
  set(CPACK_DEBIAN_PACKAGE_MAINTAINER "Mazen <mazen@illumed.net>")
  set(CPACK_DEBIAN_PACKAGE_HOMEPAGE "https://github.com/rookiejet/alldav")
  set(CPACK_RPM_PACKAGE_LICENSE "MIT")
  set(CPACK_RPM_PACKAGE_GROUP "Applications/Internet")
  set(CPACK_RPM_PACKAGE_URL "https://github.com/rookiejet/alldav")
  set(CPACK_RPM_PACKAGE_REQUIRES_PREUN "systemd")
  set(CPACK_RPM_PACKAGE_REQUIRES_POSTUN "systemd")
  # Runtime dependencies follow the feature probes.
  set(_alldav_deb_depends "libc6, libgcc-s1, zlib1g")
  set(_alldav_rpm_requires "glibc, zlib")
  if(ALLDAV_HAVE_ICAL)
    string(APPEND _alldav_deb_depends ", libical3")
    string(APPEND _alldav_rpm_requires ", libical")
  endif()
  if(ALLDAV_HAVE_LDAP)
    # Debian trixie renamed libldap-2.5-0 to libldap2 (the library
    # is now libldap.so.2, no longer libldap-2.5.so.0); pick by the
    # library the build host actually has.
    find_file(_alldav_libldap_trixie NAMES libldap.so.2
              PATHS /usr/lib/x86_64-linux-gnu /usr/lib/aarch64-linux-gnu
              NO_DEFAULT_PATH)
    if(_alldav_libldap_trixie)
      string(APPEND _alldav_deb_depends ", libldap2")
    else()
      string(APPEND _alldav_deb_depends ", libldap-2.5-0")
    endif()
    string(APPEND _alldav_rpm_requires ", openldap-libs")
  endif()
  if(ALLDAV_HAVE_ARGON2)
    string(APPEND _alldav_deb_depends ", libargon2-1")
    string(APPEND _alldav_rpm_requires ", libargon2")
  endif()
  if(TARGET davh2o OR ALLDAV_HAVE_NEXTCLOUD)
    string(APPEND _alldav_deb_depends ", libssl3")
    string(APPEND _alldav_rpm_requires ", openssl-libs")
  endif()
  set(CPACK_DEBIAN_PACKAGE_DEPENDS ${_alldav_deb_depends})
  set(CPACK_RPM_PACKAGE_REQUIRES ${_alldav_rpm_requires})
  set(CPACK_GENERATOR "DEB;RPM")
  set(CPACK_COMPONENTS_ALL runtime)
  set(CPACK_COMPONENT_RUNTIME_DISPLAY_NAME "alldavd daemon")
  set(CPACK_COMPONENT_RUNTIME_DESCRIPTION "Production daemon, admin tool, configuration and service assets.")
  # DEB/RPM package per-component by default; without these CPack
  # falls back to a monolithic package with every component's files.
  set(CPACK_DEB_COMPONENT_INSTALL ON)
  set(CPACK_RPM_COMPONENT_INSTALL ON)
  set(CPACK_DEBIAN_RUNTIME_PACKAGE_CONTROL_EXTRA "${CMAKE_CURRENT_SOURCE_DIR}/packaging/debian/postinst")
  set(CPACK_RPM_RUNTIME_POST_INSTALL_SCRIPT_FILE "${CMAKE_CURRENT_SOURCE_DIR}/packaging/rpm-post.in")
  set(CPACK_DEBIAN_RUNTIME_PACKAGE_NAME "alldavd")
  if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64)$")
    set(_alldav_deb_arch "amd64")
  elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^aarch64")
    set(_alldav_deb_arch "arm64")
  else()
    set(_alldav_deb_arch ${CMAKE_SYSTEM_PROCESSOR})
  endif()
  set(CPACK_DEBIAN_RUNTIME_FILE_NAME "alldavd_${PROJECT_VERSION}_${_alldav_deb_arch}.deb")
  set(CPACK_RPM_RUNTIME_PACKAGE_NAME "alldavd")
  include(CPack)
endif()
