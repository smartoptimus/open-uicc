# SPDX-License-Identifier: CC-BY-SA-4.0

ss_add_test(tuak_test LIBS milenage crypto)
target_include_directories(tuak_test PRIVATE ${PROJECT_SOURCE_DIR}/src/softsim)
