# Noise-C uses autotools upstream. Compile only the protocol core and the
# backends needed for Noise_XK_25519_ChaChaPoly_SHA256.
include(FetchContent)
FetchContent_Declare(noise_c
    URL https://codeload.github.com/rweather/noise-c/tar.gz/cfe25410979a87391bb9ac8d4d4bef64e9f268c6
    URL_HASH SHA256=d95cdd666124e9d1175c0c24024d7cabcd71149a9dbfe0de3aca43c562f7ac12
)
FetchContent_MakeAvailable(noise_c)

add_library(evorlink-noise STATIC
    ${noise_c_SOURCE_DIR}/src/protocol/cipherstate.c
    ${noise_c_SOURCE_DIR}/src/protocol/dhstate.c
    ${noise_c_SOURCE_DIR}/src/protocol/handshakestate.c
    ${noise_c_SOURCE_DIR}/src/protocol/hashstate.c
    ${noise_c_SOURCE_DIR}/src/protocol/names.c
    ${noise_c_SOURCE_DIR}/src/protocol/patterns.c
    ${noise_c_SOURCE_DIR}/src/protocol/symmetricstate.c
    ${noise_c_SOURCE_DIR}/src/protocol/util.c
    ${noise_c_SOURCE_DIR}/src/backend/sodium/hash-sha256.c
    src/noise_backend.c
)
target_compile_features(evorlink-noise PRIVATE c_std_11)
target_compile_definitions(evorlink-noise PRIVATE USE_LIBSODIUM=1)
target_include_directories(evorlink-noise
    PUBLIC "${noise_c_SOURCE_DIR}/include"
    PRIVATE "${noise_c_SOURCE_DIR}/src/protocol"
)
target_link_libraries(evorlink-noise PRIVATE ${sodium_target})
