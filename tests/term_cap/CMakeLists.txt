# SPDX-License-Identifier: CC-BY-SA-4.0

ss_add_test(term_cap_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
target_include_directories(term_cap_test PRIVATE ${PROJECT_SOURCE_DIR}/src/softsim)
