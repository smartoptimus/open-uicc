# SPDX-License-Identifier: CC-BY-SA-4.0

ss_add_test(ecies_test LIBS crypto)
target_include_directories(ecies_test PRIVATE ${PROJECT_SOURCE_DIR}/src/softsim)
