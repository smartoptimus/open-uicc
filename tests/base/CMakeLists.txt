# SPDX-License-Identifier: CC-BY-SA-4.0

ss_add_test(base_test NO_OK LIBS uicc)
target_include_directories(base_test PRIVATE ${PROJECT_SOURCE_DIR}/src/softsim)
