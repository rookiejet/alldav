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

add_library(alldav-util STATIC
  src/util/buf.c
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
    set(ALLDAV_HAVE_ICAL ON)
    add_library(adical STATIC
      src/ical/ical.c
      src/ical/vcard.c
    )
    target_include_directories(adical PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include> ${LIBICAL_INCLUDE_DIRS} /usr/include/libical)
    target_link_libraries(adical PUBLIC alldav-util ${LIBICAL_LIBRARIES})
    alldav_harden(adical)
  else()
    message(STATUS "libical not found: CalDAV/CardDAV disabled")
  endif()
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
endif()

# ---- libdavcore (transport-independent DAV engine + stores) ----
add_library(davcore STATIC
  src/core/dav.c
  src/core/report.c
  src/core/queries.c
  src/core/locking.c
  src/store/fs.c
)
if(ALLDAV_HAVE_ICAL)
  target_link_libraries(davcore PUBLIC adical)
  target_compile_definitions(davcore PRIVATE ALLDAV_HAVE_ICAL=1)
endif()
target_include_directories(davcore PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
target_link_libraries(davcore PUBLIC alldav-util davxml vdir lockdav)
alldav_harden(davcore)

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
    list(APPEND DAVAPPAUTH_SOURCES src/auth/apppw.c)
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
  )
  target_include_directories(nextcloud PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
  target_link_libraries(nextcloud PUBLIC davcore OpenSSL::Crypto)
  target_compile_definitions(nextcloud PRIVATE ALLDAV_HAVE_LIBCRYPTO=1)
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
  add_executable(test-apppw tests/unit/test_apppw.c)
  target_link_libraries(test-apppw PRIVATE davappauth)
alldav_harden(test-apppw)
  add_test(NAME apppw COMMAND test-apppw)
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

if(ALLDAV_BUILD_TESTS AND ALLDAV_HAVE_NEXTCLOUD)
  add_executable(test-nextcloud tests/unit/test_nextcloud.c)
  target_link_libraries(test-nextcloud PRIVATE nextcloud)
alldav_harden(test-nextcloud)
  add_test(NAME nextcloud COMMAND test-nextcloud WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR})
endif()

option(ALLDAV_BUILD_BENCH "Build micro-benchmarks" OFF)
if(ALLDAV_BUILD_BENCH)
  add_executable(bench-dav tests/bench/bench_dav.c)
  target_link_libraries(bench-dav PRIVATE davcore)
alldav_harden(bench-dav)
endif()

if(ALLDAV_BUILD_TESTS)
  add_executable(test-dav tests/unit/test_dav.c)
  target_link_libraries(test-dav PRIVATE davcore)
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
    install(FILES ${ALLDAV_MAN_OUTPUT} DESTINATION ${CMAKE_INSTALL_MANDIR}/man1)
  else()
    message(WARNING "lowdown/awk not found: man pages not built (sources in man/)")
  endif()
endif()

# ---- packaging examples (systemd unit, FreeBSD rc.d script) ----
# Written ahead against DESIGN Sec. 12 for the production daemon;
# installed as documentation/examples, never auto-enabled.
option(ALLDAV_INSTALL_PACKAGING "Install packaging examples" ON)
if(ALLDAV_INSTALL_PACKAGING)
  install(FILES packaging/systemd/alldavd.service
          DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/alldav/examples/systemd)
  install(FILES packaging/freebsd/alldavd
          DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/alldav/examples/freebsd
          PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE WORLD_READ WORLD_EXECUTE)
endif()

# ---- alldav-admin (credential administration) ----
if(ALLDAV_HAVE_ARGON2)
  add_executable(alldav-admin tools/alldav-admin.c)
  target_link_libraries(alldav-admin PRIVATE davappauth)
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
          INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
  install(DIRECTORY include/alldav
          DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
          FILES_MATCHING PATTERN "*.h")
  if(TARGET alldavd)
    install(TARGETS alldavd RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
  endif()
  if(TARGET alldavd-h2o)
    install(TARGETS alldavd-h2o RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
  endif()
  if(TARGET alldavd-standalone)
    install(TARGETS alldavd-standalone RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
  endif()
  if(TARGET alldav-admin)
    install(TARGETS alldav-admin RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
  endif()
  install(FILES LICENSE README.md
          DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/alldav)
  install(EXPORT alldav-targets
          FILE alldav-targets.cmake
          NAMESPACE alldav::
          DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/alldav)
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
          DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/alldav)
endif()
