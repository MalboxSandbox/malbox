set(PACKAGE_VERSION "0.1.0")

# Version compatibility check, following semver:
#   - before 1.0, every minor release may break: require the same major AND minor
#     (CMake's SameMinorVersion policy);
#   - from 1.0, require the same major (SameMajorVersion policy).
# In both cases the installed SDK must not be older than the requested version.
#
# `cargo xtask dist-cpp-sdk` stamps PACKAGE_VERSION with the workspace version.
if("${PACKAGE_VERSION}" MATCHES "^([0-9]+)\\.([0-9]+)")
    set(_malbox_major "${CMAKE_MATCH_1}")
    set(_malbox_minor "${CMAKE_MATCH_2}")
else()
    set(_malbox_major "${PACKAGE_VERSION}")
    set(_malbox_minor "0")
endif()

if("${PACKAGE_FIND_VERSION}" STREQUAL "")
    set(PACKAGE_VERSION_COMPATIBLE TRUE)
elseif("${PACKAGE_FIND_VERSION}" VERSION_GREATER "${PACKAGE_VERSION}")
    set(PACKAGE_VERSION_COMPATIBLE FALSE)
elseif(NOT "${PACKAGE_FIND_VERSION_MAJOR}" STREQUAL "${_malbox_major}")
    set(PACKAGE_VERSION_COMPATIBLE FALSE)
elseif("${_malbox_major}" EQUAL 0
       AND NOT "${PACKAGE_FIND_VERSION_MINOR}" STREQUAL "${_malbox_minor}")
    set(PACKAGE_VERSION_COMPATIBLE FALSE)
else()
    set(PACKAGE_VERSION_COMPATIBLE TRUE)
    if("${PACKAGE_FIND_VERSION}" STREQUAL "${PACKAGE_VERSION}")
        set(PACKAGE_VERSION_EXACT TRUE)
    endif()
endif()

unset(_malbox_major)
unset(_malbox_minor)
