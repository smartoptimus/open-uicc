# SPDX-License-Identifier: CC-BY-SA-4.0

ss_add_test(linked_ef_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
