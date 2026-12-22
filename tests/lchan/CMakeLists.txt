# SPDX-License-Identifier: CC-BY-SA-4.0

# The test opens channels 1 to 3, so it needs the default of 4 channels or more
if(CONFIG_SS_LCHAN_MAX GREATER_EQUAL 4)
	ss_add_test(lchan_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
endif()
