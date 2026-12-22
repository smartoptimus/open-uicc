# SPDX-License-Identifier: CC-BY-SA-4.0

ss_add_test(get_identity_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
target_include_directories(get_identity_test PRIVATE ${PROJECT_SOURCE_DIR}/src/softsim)
