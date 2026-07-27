# SPDX-License-Identifier: GPL-2.0-only

noinst_SCRIPTS = README kill_relayd launch_ust_app \
				 test_multi_sessions_per_uid_10app \
				 test_multi_sessions_per_uid_5app_streaming \
				 test_multi_sessions_per_uid_5app_streaming_kill_relayd
EXTRA_DIST = README kill_relayd launch_ust_app \
             test_multi_sessions_per_uid_10app \
             test_multi_sessions_per_uid_5app_streaming \
             test_multi_sessions_per_uid_5app_streaming_kill_relayd

all-local:
	@if [ x"$(srcdir)" != x"$(builddir)" ]; then \
		for script in $(EXTRA_DIST); do \
			cp -f $(srcdir)/$$script $(builddir); \
		done; \
	fi

clean-local:
	@if [ x"$(srcdir)" != x"$(builddir)" ]; then \
		for script in $(EXTRA_DIST); do \
			rm -f $(builddir)/$$script; \
		done; \
	fi
