cmake_minimum_required(VERSION 3.20)
project(mldsa_passkeys LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(MLDSA_PK_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

# OpenSSL is used for ES256 (P-256 ECDSA) and RAND_bytes only. ML-DSA, SHAKE, SHA-256,
# CBOR, JSON and base64url are implemented in this directory.
find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)

set(WARNINGS -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion -Werror)
if(MLDSA_PK_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
  add_link_options(-fsanitize=address,undefined)
endif()

add_library(mldsa_passkeys
  src/common.cpp src/hash.cpp src/mldsa.cpp src/cbor.cpp src/json.cpp src/cose.cpp src/webauthn.cpp)
target_include_directories(mldsa_passkeys PUBLIC include)
target_compile_options(mldsa_passkeys PRIVATE ${WARNINGS} -fno-exceptions)
target_link_libraries(mldsa_passkeys PUBLIC OpenSSL::Crypto)

add_executable(bench tools/bench.cpp)
target_compile_options(bench PRIVATE ${WARNINGS})
target_link_libraries(bench PRIVATE mldsa_passkeys)

add_executable(gen_fixture tools/gen_fixture.cpp)
target_compile_options(gen_fixture PRIVATE ${WARNINGS})
target_link_libraries(gen_fixture PRIVATE mldsa_passkeys)
target_compile_definitions(gen_fixture PRIVATE VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../test/vectors")

enable_testing()
foreach(t primitives mldsa webauthn interop)
  add_executable(test_${t} tests/test_${t}.cpp)
  target_compile_options(test_${t} PRIVATE ${WARNINGS})
  target_link_libraries(test_${t} PRIVATE mldsa_passkeys)
  target_compile_definitions(test_${t} PRIVATE VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../test/vectors")
  add_test(NAME ${t} COMMAND test_${t})
endforeach()
