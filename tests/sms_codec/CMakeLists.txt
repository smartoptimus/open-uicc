# SPDX-License-Identifier: CC-BY-SA-4.0

ss_add_test(sms_codec_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
ss_add_test(sms_tpdu_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
