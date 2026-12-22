# SPDX-License-Identifier: CC-BY-SA-4.0

ss_add_test(pin_tearing_test FILES LIBS uicc milenage crypto storage $<$<TARGET_EXISTS:utils>:utils>)
target_link_options(pin_tearing_test PRIVATE "-Wl,--wrap=ss_fs_write_file_record")
