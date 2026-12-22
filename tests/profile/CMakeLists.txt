# SPDX-License-Identifier: CC-BY-SA-4.0

# With -DCONFIG_USE_UTILS=y; the check uses MILENAGE, so not with external
# key loading
if(TARGET utils AND NOT CONFIG_EXTERNAL_KEY_LOAD)
	ss_add_test(profile_test FILES LIBS utils uicc milenage crypto storage)
endif()
