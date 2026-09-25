<?php

namespace YuraCodeSecurity\Admin;

use YuraCodeSecurity\Core\AutoUpdateAll;

/**
 * "Enable auto-updates" banner for the settings screen.
 *
 * WordPress plugin auto-updates are opt-in (off by default). This nudges the
 * administrator to add YuraCode Security to the `auto_update_plugins` option,
 * so the plugin keeps receiving security fixes without manual updates. The
 * choice is recorded in its own option, not the settings option, whose
 * sanitizer only persists schema keys.
 */
class AutoUpdate {
	const HANDLE = 'yuracode_security_auto_update';
	const OPTION = 'yuracode-security_auto_update_notice';

	public static function basename() {
		return plugin_basename(YURACODESECURITY_FILE);
	}

	public static function is_enabled() {
		$plugins = get_site_option('auto_update_plugins', array());

		return is_array($plugins) && in_array(self::basename(), $plugins, true);
	}

	/**
	 * Whether auto-updates can be turned on at all. A constant or filter can
	 * disable the whole updater, and some hosts hide the per-plugin UI.
	 */
	public static function can_enable() {
		if (apply_filters('automatic_updater_disabled', false)) {
			return false;
		}

		if (function_exists('wp_is_auto_update_enabled_for_type')) {
			return wp_is_auto_update_enabled_for_type('plugin');
		}

		return true;
	}

	public static function is_dismissed() {
		return 'dismissed' === get_option(self::OPTION, '');
	}

	public static function should_show() {
		if (AutoUpdateAll::is_on()) {
			return false;
		}

		return self::can_enable() && !self::is_enabled() && !self::is_dismissed();
	}

	public static function set_enabled($enabled) {
		$plugins = get_site_option('auto_update_plugins', array());
		$plugins = is_array($plugins) ? $plugins : array();
		$index = array_search(self::basename(), $plugins, true);

		if ($enabled && false === $index) {
			$plugins[] = self::basename();
		}

		if (!$enabled && false !== $index) {
			unset($plugins[$index]);
			$plugins = array_values($plugins);
		}

		update_site_option('auto_update_plugins', $plugins);
		update_option(self::OPTION, $enabled ? 'enabled' : 'dismissed');
	}

	/**
	 * admin-post handler for the banner's Yes/No buttons.
	 */
	public static function handle() {
		if (!current_user_can('manage_options')) {
			wp_die(esc_html__('You are not allowed to change this setting.', 'yuracode-security'));
		}

		check_admin_referer(self::HANDLE);

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified by check_admin_referer() above.
		$choice = isset($_POST['ycs_auto_update']) ? sanitize_key(wp_unslash($_POST['ycs_auto_update'])) : '';

		if ('yes' === $choice) {
			self::set_enabled(true);
		}

		if ('no' === $choice) {
			self::set_enabled(false);
		}

		wp_safe_redirect(self::settings_url());
		exit();
	}

	/**
	 * Render the banner on the plugin's settings screen.
	 */
	public static function render() {
		if (AutoUpdateAll::is_on() || self::is_enabled() || self::is_dismissed()) {
			return;
		}

		$can_enable = self::can_enable();
		$message = $can_enable
			? __(
				'Do you want YuraCode Security to update itself automatically, so it always runs the latest security fixes?',
				'yuracode-security',
			)
			: __(
				'Automatic updates are disabled on this site, so YuraCode Security cannot enable them. Ask your host or developer to keep the plugin updated.',
				'yuracode-security',
			);
		?>
		<div class="notice notice-info ycs-auto-update">
			<p><?php echo esc_html($message); ?></p>
			<form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
				<input type="hidden" name="action" value="<?php echo esc_attr(self::HANDLE); ?>" />
				<?php wp_nonce_field(self::HANDLE); ?>
				<p>
					<?php if ($can_enable): ?>
						<button type="submit" name="ycs_auto_update" value="yes" class="button button-primary">
							<?php esc_html_e('Yes, enable auto-updates', 'yuracode-security'); ?>
						</button>
					<?php endif; ?>
					<button type="submit" name="ycs_auto_update" value="no" class="button-link">
						<?php echo esc_html($can_enable ? __('No thanks', 'yuracode-security') : __('Dismiss', 'yuracode-security')); ?>
					</button>
				</p>
			</form>
		</div>
		<?php
	}

	private static function settings_url() {
		return add_query_arg(array('page' => SettingsPage::PAGE), admin_url('options-general.php'));
	}
}
