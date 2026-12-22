# SPDX-License-Identifier: CC-BY-SA-4.0

# uses logical channel 1
if(CONFIG_SS_LCHAN_MAX GREATER_EQUAL 2)
	ss_add_test(dispatch_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
endif()
