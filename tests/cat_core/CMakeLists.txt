# SPDX-License-Identifier: CC-BY-SA-4.0

# Without SMS the REFRESH part is left out and the output differs
if(CONFIG_DISABLE_SMS)
	ss_add_test(cat_core_test FILES NO_OK LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
else()
	ss_add_test(cat_core_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
endif()
target_include_directories(cat_core_test PRIVATE ${PROJECT_SOURCE_DIR}/src/softsim)
