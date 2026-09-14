<?php

namespace YuraCodeSecurity\Admin;

use YuraCodeSecurity\Plugin;

class Schema {
	public static function sections() {
		$sections = array(
			'yuracode-security_hardening_core' => array(
				'title' => __('WordPress Core', 'yuracode-security'),
				'desc' => __('Core hardening: XML-RPC, version disclosure, and login messages.', 'yuracode-security'),
			),
			'yuracode-security_hardening_api' => array(
				'title' => __('APIs & External Requests', 'yuracode-security'),
				'desc' => __('Restrict the REST API, application passwords, and AI prompts.', 'yuracode-security'),
			),
			'yuracode-security_hardening_frontend' => array(
				'title' => __('Front-end & Head Cleanup', 'yuracode-security'),
				'desc' => __('Remove bloat and privacy leaks from the front end.', 'yuracode-security'),
			),
			'yuracode-security_login' => array(
				'title' => __('Login Protection', 'yuracode-security'),
				'desc' => __('Limit failed login attempts and lock out brute-force attacks.', 'yuracode-security'),
			),
			'yuracode-security_firewall_8g' => array(
				'title' => __('Firewall: 8G Ruleset', 'yuracode-security'),
				'desc' => __(
					'Blocks malicious requests at the Apache level, before WordPress loads. Powered by the open-source 8G Firewall by Perishable Press (perishablepress.com).',
					'yuracode-security',
				),
			),
			'yuracode-security_firewall_hardening' => array(
				'title' => __('Firewall: Apache Hardening', 'yuracode-security'),
				'desc' => __('Extra .htaccess protections for sensitive files and uploads.', 'yuracode-security'),
			),
		);

		return apply_filters('yuracode_security_schema_sections', $sections);
	}

	public static function fields() {
		$fields = array();

		// Each feature class declares its own fields, in registry order.
		foreach (Plugin::features() as $class) {
			foreach ($class::fields() as $field) {
				$fields[] = $field;
			}
		}

		return apply_filters('yuracode_security_schema_fields', $fields);
	}
}
