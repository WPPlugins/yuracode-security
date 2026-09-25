<?php

namespace YuraCodeSecurity\Core;

use YuraCodeSecurity\Plugin;

/**
 * Auto-update every plugin and theme.
 *
 * WordPress auto-updates are opt-in per item. Forcing them on is a filter,
 * not a stored list, so it is re-evaluated on every run and covers plugins
 * and themes installed after the toggle is enabled. Core also consults the
 * same filter when rendering the Plugins/Themes screens, so those show the
 * items as force-managed without writing the per-item options.
 *
 * The updater still refuses to run when the host disabled it (e.g.
 * DISALLOW_FILE_MODS or AUTOMATIC_UPDATER_DISABLED), when the filesystem is
 * not writable, on a VCS checkout, or when WP-Cron never fires. A per-item
 * `disable_autoupdate` flag from WordPress.org is respected.
 */
class AutoUpdateAll {
	public static function init(array $settings) {
		$hardening = isset($settings['hardening']) ? $settings['hardening'] : array();

		if (empty($hardening['auto_update_all'])) {
			return;
		}

		add_filter('auto_update_plugin', array(self::class, 'force_update'), 10, 2);
		add_filter('auto_update_theme', array(self::class, 'force_update'), 10, 2);
	}

	/**
	 * Force auto-updates unless WordPress.org flagged the item as unsafe.
	 *
	 * @param mixed $update Whether core chose to auto-update the item.
	 * @param mixed $item   The update offer.
	 *
	 * @return mixed
	 */
	public static function force_update($update, $item) {
		if (!empty($item->disable_autoupdate)) {
			return $update;
		}

		return true;
	}

	/**
	 * Whether the toggle is on (reads merged settings).
	 */
	public static function is_on() {
		$settings = Plugin::settings();
		$hardening = isset($settings['hardening']) ? $settings['hardening'] : array();

		return !empty($hardening['auto_update_all']);
	}

	public static function defaults() {
		return array(
			'hardening' => array(
				'auto_update_all' => 0,
			),
		);
	}

	public static function fields() {
		return array(
			array(
				'yuracode-security_hardening_core',
				'auto_update_all',
				__('Auto-update all plugins and themes', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'hardening.auto_update_all',
					'tip' => __(
						'Forces WordPress to install the latest available version of every plugin and theme automatically, including ones you add later. Needs a working WP-Cron and writable files; it cannot override auto-updates disabled by your host. Off by default because jumping to the latest version can break a site.',
						'yuracode-security',
					),
				),
			),
		);
	}
}
