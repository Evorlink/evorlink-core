if(DEFINED VCPKG_TARGET_TRIPLET)
    find_package(unofficial-sodium CONFIG REQUIRED)
    set(sodium_target unofficial-sodium::sodium)
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium>=1.0.19)
    set(sodium_target PkgConfig::SODIUM)
endif()

include(noise.cmake)

add_library(evorlink-crypto STATIC)
target_sources(evorlink-crypto
    PUBLIC
        FILE_SET HEADERS
        BASE_DIRS include
        FILES
            include/evorlink/crypto/aead.hpp
            include/evorlink/crypto/crypto_error.hpp
            include/evorlink/crypto/hash.hpp
            include/evorlink/crypto/hkdf.hpp
            include/evorlink/crypto/noise.hpp
            include/evorlink/crypto/random.hpp
            include/evorlink/crypto/secure_memory.hpp
            include/evorlink/crypto/types.hpp
            include/evorlink/crypto/x25519.hpp
    PRIVATE
        src/sodium.cpp
        src/noise.cpp
)
target_link_libraries(evorlink-crypto
    PUBLIC evorlink::common
    PRIVATE ${sodium_target} evorlink-noise
)
set_target_properties(evorlink-crypto PROPERTIES VERIFY_INTERFACE_HEADER_SETS ON)
add_library(evorlink::crypto ALIAS evorlink-crypto)
