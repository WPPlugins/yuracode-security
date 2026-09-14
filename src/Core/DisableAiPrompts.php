<?php

namespace YuraCodeSecurity\Core;

class DisableAiPrompts {
	public static function supported() {
		// The AI Client API (and its prompt-prevention filter) shipped in
		// WordPress 7.0. Detect it by capability, not a hardcoded version, so
		// backports keep working and older WordPress stays clean.
		return function_exists('wp_supports_ai');
	}

	public static function init(array $settings) {
		$hardening = isset($settings['hardening']) ? $settings['hardening'] : array();

		if (empty($hardening['disable_ai_prompts']) || !self::supported()) {
			return;
		}

		add_filter('wp_ai_client_prevent_prompt', '__return_true');
	}

	public static function defaults() {
		return array(
			'hardening' => array(
				'disable_ai_prompts' => 1,
			),
		);
	}

	public static function fields() {
		// The toggle is meaningless on WordPress without the AI Client API,
		// so it only appears where it can do something.
		if (!self::supported()) {
			return array();
		}

		return array(
			array(
				'yuracode-security_hardening_api',
				'disable_ai_prompts',
				__('Disable AI prompts', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'hardening.disable_ai_prompts',
					'tip' => __(
						'Blocks plugins and core from sending prompts through the AI client API (WordPress 7.0+). On by default; if you use an AI feature, turn this off.',
						'yuracode-security',
					),
				),
			),
		);
	}
}
