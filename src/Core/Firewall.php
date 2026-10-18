<?php

namespace YuraCodeSecurity\Core;

/**
 * Firewall feature (declarative group).
 *
 * The 8G ruleset and Apache hardening have no request-time hooks: they are
 * written to .htaccess by Firewall\HtaccessManager whenever settings change
 * (and on activation). This class only declares the group's defaults and
 * schema fields, so the feature stays movable like any other.
 */
class Firewall {
	public static function defaults() {
		return array(
			'firewall' => array(
				'enabled' => 1,
				'query_string' => 1,
				'request_uri' => 1,
				'user_agent' => 1,
				'referrer' => 1,
				'cookie' => 1,
				'request_method' => 1,
				'protect_config' => 1,
				'block_includes' => 1,
				'protect_uploads' => 1,
			),
		);
	}

	public static function fields() {
		return array(
			array(
				'yuracode-security_firewall_8g',
				'enabled',
				__('Enable firewall', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'firewall.enabled',
					'tip' => __(
						'Master switch. Writes the 8G rules to your root .htaccess so they run before WordPress loads. When off, the Apache Hardening options (including uploads protection) are inactive too — your choices are kept and restored when you re-enable. On by default.',
						'yuracode-security',
					),
				),
			),
			array(
				'yuracode-security_firewall_8g',
				'query_string',
				__('Block malicious query strings', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'firewall.query_string',
					'tip' => __(
						'Blocks SQL injection and directory-traversal attempts in the query string. On by default.',
						'yuracode-security',
					),
				),
			),
			array(
				'yuracode-security_firewall_8g',
				'request_uri',
				__('Block malicious request URIs', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'firewall.request_uri',
					'tip' => __(
						'Blocks requests to known malicious paths, shells, and backdoors. On by default.',
						'yuracode-security',
					),
				),
			),
			array(
				'yuracode-security_firewall_8g',
				'user_agent',
				__('Block bad user agents', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'firewall.user_agent',
					'tip' => __(
						'Blocks requests from known bad bots, scrapers, and attack tools. On by default.',
						'yuracode-security',
					),
				),
			),
			array(
				'yuracode-security_firewall_8g',
				'referrer',
				__('Block bad referrers', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'firewall.referrer',
					'tip' => __(
						'Blocks spam and injection attempts sent via the HTTP referrer. On by default.',
						'yuracode-security',
					),
				),
			),
			array(
				'yuracode-security_firewall_8g',
				'cookie',
				__('Block suspicious cookies', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'firewall.cookie',
					'tip' => __('Blocks requests with suspicious cookie content. On by default.', 'yuracode-security'),
				),
			),
			array(
				'yuracode-security_firewall_8g',
				'request_method',
				__('Block dangerous request methods', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'firewall.request_method',
					'tip' => __(
						'Blocks dangerous HTTP methods such as TRACE, TRACK, and CONNECT. On by default.',
						'yuracode-security',
					),
				),
			),
			array(
				'yuracode-security_firewall_hardening',
				'protect_config',
				__('Protect wp-config.php and sensitive files', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'firewall.protect_config',
					'tip' => __(
						'Denies direct access to wp-config.php and error_log, to database dumps and logs (.sql, .log and their archives), to backup and temp files (.bak, .old, .tmp, .swp, .save, .backup, .ini), and to readme.html / license.txt, which leak your WordPress version. On by default.',
						'yuracode-security',
					),
				),
			),
			array(
				'yuracode-security_firewall_hardening',
				'block_includes',
				__('Block direct access to wp-includes', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'firewall.block_includes',
					'tip' => __(
						'Blocks direct requests to PHP files in wp-includes, which should never be loaded directly. On by default.',
						'yuracode-security',
					),
				),
			),
			array(
				'yuracode-security_firewall_hardening',
				'protect_uploads',
				__('Block PHP execution in uploads', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'firewall.protect_uploads',
					'tip' => __(
						"Writes an .htaccess into wp-content/uploads so uploaded PHP files can't execute, blocking a common shell-upload path. On by default.",
						'yuracode-security',
					),
				),
			),
		);
	}
}
