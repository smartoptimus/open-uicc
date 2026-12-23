# SPDX-License-Identifier: CC-BY-SA-4.0

if(NOT CONFIG_DISABLE_GP)
	ss_add_test(fileview_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
endif()
