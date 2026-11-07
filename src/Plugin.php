<?php

namespace Bollwerk;

use Bollwerk\Admin\SettingsPage;
use Bollwerk\Core\AutoUpdateAll;
use Bollwerk\Core\Comments;
use Bollwerk\Core\DisableAiPrompts;
use Bollwerk\Core\DisableAppPasswords;
use Bollwerk\Core\DisableFileEdit;
use Bollwerk\Core\DisableSelfPing;
use Bollwerk\Core\DisableXmlRpc;
use Bollwerk\Core\Emojis;
use Bollwerk\Core\Firewall;
use Bollwerk\Core\GenericLoginErrors;
use Bollwerk\Core\HideVersion;
use Bollwerk\Core\LoginProtection;
use Bollwerk\Core\RestrictBatch;
use Bollwerk\Core\SecurityHeaders;
use Bollwerk\Core\TemplateGuard;
use Bollwerk\Firewall\HtaccessManager;
use Bollwerk\Helper\Ip;

class Plugin {
	const OPTION = 'bollwerk_settings';

	/**
	 * Feature registry, in settings-page order.
	 *
	 * Every feature is one class implementing `defaults()` and `fields()`;
	 * `init(array $settings)` is optional and only present for features with
	 * request-time hooks (the firewall is purely declarative).
	 *
	 * @return string[]
	 */
	public static function features() {
		return array(
			DisableXmlRpc::class,
			HideVersion::class,
			GenericLoginErrors::class,
			DisableFileEdit::class,
			AutoUpdateAll::class,
			TemplateGuard::class,
			Comments::class,
			DisableAppPasswords::class,
			DisableAiPrompts::class,
			RestrictBatch::class,
			Emojis::class,
			DisableSelfPing::class,
			SecurityHeaders::class,
			LoginProtection::class,
			Firewall::class,
		);
	}

	public static function init() {
		$settings = self::settings();

		foreach (self::features() as $class) {
			if (method_exists($class, 'init')) {
				$class::init($settings);
			}
		}

		if (is_multisite()) {
			add_action('wp_initialize_site', array(self::class, 'initialize_site'), 10, 2);
		}

		SettingsPage::init();

		do_action('bollwerk_init');
	}

	/**
	 * Activate for one site, or for the whole network when WordPress passes
	 * $network_wide (network activation fires this once, in the main site's
	 * context, so every site's option row must be seeded explicitly).
	 *
	 * @param bool $network_wide Whether activation covers the whole network.
	 */
	public static function activate($network_wide = false) {
		if ($network_wide && is_multisite()) {
			foreach ((array) get_sites(array('fields' => 'ids', 'number' => 0)) as $site_id) {
				switch_to_blog((int) $site_id);
				self::seed_settings();
				restore_current_blog();
			}
		} else {
			self::seed_settings();
		}

		HtaccessManager::apply_settings();
	}

	/**
	 * Deactivate for one site, or for the whole network. The shared .htaccess
	 * block is removed once, from the managing (main) site only;
	 * HtaccessManager enforces that itself.
	 *
	 * @param bool $network_wide Whether deactivation covers the whole network.
	 */
	public static function deactivate($network_wide = false) {
		HtaccessManager::remove();

		if ($network_wide && is_multisite()) {
			foreach ((array) get_sites(array('fields' => 'ids', 'number' => 0)) as $site_id) {
				switch_to_blog((int) $site_id);
				delete_transient(Ip::key());
				restore_current_blog();
			}
		} else {
			delete_transient(Ip::key());
		}
	}

	private static function seed_settings() {
		if (false === get_option(self::OPTION)) {
			add_option(self::OPTION, self::defaults());
		}
	}

	/**
	 * Give a newly created network site the same state as a site that was
	 * present at network activation: a seeded settings option and, while the
	 * firewall's uploads guard is on, a guard in its own uploads directory.
	 *
	 * Only acts while the plugin is network-active; per-site activations
	 * have nothing to do with site creation.
	 *
	 * @param \WP_Site $new_site The site being created.
	 */
	public static function initialize_site($new_site) {
		$network_plugins = get_site_option('active_sitewide_plugins', array());
		$active = array_keys(is_array($network_plugins) ? $network_plugins : array());

		if (!in_array(plugin_basename(BOLLWERK_FILE), $active, true)) {
			return;
		}

		// The main site drives the network-wide firewall state.
		$saved = get_blog_option((int) get_main_site_id(), self::OPTION);
		$settings = array_replace_recursive(self::defaults(), is_array($saved) ? $saved : array());

		switch_to_blog((int) $new_site->blog_id);
		self::seed_settings();

		if (!empty($settings['firewall']['protect_uploads']) && HtaccessManager::server_supports_htaccess()) {
			HtaccessManager::write_uploads();
		}

		restore_current_blog();
	}

	public static function settings() {
		$saved = get_option(self::OPTION, array());

		if (!is_array($saved)) {
			$saved = array();
		}

		return array_replace_recursive(self::defaults(), $saved);
	}

	public static function defaults() {
		$defaults = array();

		foreach (self::features() as $class) {
			$defaults = array_replace_recursive($defaults, $class::defaults());
		}

		return apply_filters('bollwerk_defaults', $defaults);
	}
}
