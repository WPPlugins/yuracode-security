<?php

namespace YuraCodeSecurity\Core;

class DisableFileEdit {
	public static function init(array $settings) {
		$hardening = isset($settings['hardening']) ? $settings['hardening'] : array();

		if (!empty($hardening['disable_file_edit']) && !defined('DISALLOW_FILE_EDIT')) {
			define('DISALLOW_FILE_EDIT', true);
		}
	}

	public static function defaults() {
		return array(
			'hardening' => array(
				'disable_file_edit' => 1,
			),
		);
	}

	public static function fields() {
		return array(
			array(
				'yuracode-security_hardening_core',
				'disable_file_edit',
				__('Disable theme/plugin file editor', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'hardening.disable_file_edit',
					'tip' => __(
						'Prevents editing theme and plugin files from the admin, so a hijacked admin account can\'t write backdoors. On by default; turn it off if you edit files through the admin.',
						'yuracode-security',
					),
				),
			),
		);
	}
}
