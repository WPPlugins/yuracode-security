<?php

namespace YuraCodeSecurity;

use YuraCodeSecurity\Admin\SettingsPage;
use YuraCodeSecurity\Core\AutoUpdateAll;
use YuraCodeSecurity\Core\Comments;
use YuraCodeSecurity\Core\DisableAiPrompts;
use YuraCodeSecurity\Core\DisableAppPasswords;
use YuraCodeSecurity\Core\DisableFileEdit;
use YuraCodeSecurity\Core\DisableSelfPing;
use YuraCodeSecurity\Core\DisableXmlRpc;
use YuraCodeSecurity\Core\Emojis;
use YuraCodeSecurity\Core\Firewall;
use YuraCodeSecurity\Core\GenericLoginErrors;
use YuraCodeSecurity\Core\HideVersion;
use YuraCodeSecurity\Core\LoginProtection;
use YuraCodeSecurity\Core\RestrictBatch;
use YuraCodeSecurity\Core\SecurityHeaders;
use YuraCodeSecurity\Core\TemplateGuard;
use YuraCodeSecurity\Firewall\HtaccessManager;
use YuraCodeSecurity\Helper\Ip;

class Plugin {
	const OPTION = 'yuracode-security_settings';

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

		SettingsPage::init();

		do_action('yuracode_security_init');
	}

	public static function activate() {
		if (false === get_option(self::OPTION)) {
			add_option(self::OPTION, self::defaults());
		}

		HtaccessManager::apply_settings();
	}

	public static function deactivate() {
		HtaccessManager::remove();
		delete_transient(Ip::key());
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

		return apply_filters('yuracode_security_defaults', $defaults);
	}
}
