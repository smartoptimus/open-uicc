# SPDX-License-Identifier: CC-BY-SA-4.0

ss_add_test(lifecycle_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
