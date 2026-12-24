# SPDX-License-Identifier: CC-BY-SA-4.0

ss_add_test(pkcrypto_test LIBS crypto)
target_include_directories(pkcrypto_test PRIVATE ${PROJECT_SOURCE_DIR}/src/softsim)
target_compile_definitions(pkcrypto_test PRIVATE PKCRYPTO_TEST_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
