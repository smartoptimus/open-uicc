# SPDX-License-Identifier: CC-BY-SA-4.0

if(NOT CONFIG_DISABLE_SUSPEND AND CONFIG_SS_LCHAN_MAX GREATER_EQUAL 2)
	ss_add_test(suspend_state_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
endif()
