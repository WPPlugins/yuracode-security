<?php

namespace YuraCodeSecurity\Core;

/**
 * Template-inclusion guard.
 *
 * Every front-end query template is resolved by core and then funneled
 * through the `template_include` filter right before it is included. That
 * filter is the single choke point for the whole class of bugs where
 * request-controlled data reaches template resolution and escapes the
 * active theme: Core's own fix for CVE-2026-87902 generalized from a missing
 * traversal check in get_page_template() to a containment check on every
 * resolved template path. This feature applies the same two checks to the
 * final path, so it also covers plugin- and theme-returned templates.
 *
 * A legitimate resolved template never contains `..`, `://`, a null byte, or
 * resolves outside the allowed roots, so this cannot fire on a normal site.
 * When a path does fail, the request falls back to the theme's index.php
 * instead of including the attacker-chosen file. A cheap request-time check
 * additionally 403s a request whose page slug already carries a traversal
 * signature, stopping the known payloads before any query work.
 */
class TemplateGuard {
	/**
	 * Fires when a template path is rejected, before the safe fallback is
	 * returned. Add-ons can log it or override the fallback.
	 */
	const ACTION_BLOCKED = 'yuracode_security_blocked_template';

	/**
	 * Filters the roots a resolved template is allowed to live under.
	 *
	 * @param string[] $roots Absolute directory paths.
	 */
	const FILTER_ROOTS = 'yuracode_security_allowed_template_roots';

	public static function init(array $settings) {
		$hardening = isset($settings['hardening']) ? $settings['hardening'] : array();

		if (empty($hardening['template_guard'])) {
			return;
		}

		// Run last so we validate the path other themes/plugins settled on.
		add_filter('template_include', array(self::class, 'protect'), PHP_INT_MAX);

		// And cheaply reject a poisoned page slug before any query runs.
		add_action('parse_request', array(self::class, 'reject_poisoned_pagename'), 0);
	}

	/**
	 * Replace a template path that escaped the site with the theme fallback.
	 *
	 * @param mixed $template Resolved template path.
	 *
	 * @return mixed
	 */
	public static function protect($template) {
		if (!is_string($template) || '' === $template) {
			return $template;
		}

		if (self::is_safe_template_path($template)) {
			return $template;
		}

		do_action(self::ACTION_BLOCKED, $template);

		return self::fallback_template();
	}

	/**
	 * 403 a request whose effective page slug carries a traversal signature.
	 *
	 * Runs on `parse_request`, so it sees the value WordPress actually uses
	 * (query string, POST body, or permalink) and stops the known
	 * CVE-2026-87902 payloads before template resolution or a PEAR include.
	 *
	 * @param mixed $wp The WP instance passed by the parse_request action.
	 */
	public static function reject_poisoned_pagename($wp) {
		if (!is_object($wp) || !isset($wp->query_vars['pagename'])) {
			return;
		}

		if (!self::is_poisoned_pagename($wp->query_vars['pagename'])) {
			return;
		}

		wp_die(esc_html__('Invalid page request.', 'yuracode-security'), '', array('response' => 403));
	}

	/**
	 * Whether a page slug is malformed beyond what any real slug allows.
	 *
	 * Decodes up to two levels (the exploitation uses single or double
	 * percent-encoding) and rejects null bytes and traversal segments. Real
	 * slugs never contain either, so this is false-positive free.
	 *
	 * @param mixed $value Page slug from the parsed request.
	 */
	public static function is_poisoned_pagename($value): bool {
		if (!is_string($value)) {
			return is_array($value) || is_object($value);
		}

		$decoded = $value;

		for ($i = 0; $i < 3; $i++) {
			if (str_contains($decoded, "\0") || self::has_traversal($decoded)) {
				return true;
			}

			$next = urldecode($decoded);

			if ($next === $decoded) {
				break;
			}

			$decoded = $next;
		}

		return false;
	}

	private static function has_traversal(string $path): bool {
		return 1 === preg_match('#(?:^|/)\.\.[. ]*(?:/|$)#', wp_normalize_path($path));
	}

	/**
	 * Whether a template path uses a stream wrapper or URL scheme.
	 *
	 * realpath() returns false for wrappers, so without this check they would
	 * pass the non-existent-path branch and reach the include unchanged. A
	 * Windows drive path (C:/...) is a normal absolute path, not a wrapper;
	 * core's validate_file() cannot be used here because it rejects every
	 * absolute Windows path for its colon.
	 */
	private static function has_unsafe_scheme(string $path): bool {
		$path = wp_normalize_path($path);

		if (1 !== preg_match('#^[a-z][a-z0-9+.-]*:#i', $path)) {
			return false;
		}

		return 1 !== preg_match('#^[a-z]:/#i', $path);
	}

	/**
	 * Whether a resolved template path stays inside an allowed root.
	 *
	 * @param mixed $path Resolved template path.
	 */
	public static function is_safe_template_path($path) {
		if (!is_string($path) || '' === $path) {
			return true;
		}

		// The traversal bearers: `..` (and core's Windows `.. ` form), null
		// bytes, and stream wrappers. A Windows drive path is an absolute
		// file path, not a wrapper.
		if (str_contains($path, "\0")) {
			return false;
		}

		if (self::has_traversal($path)) {
			return false;
		}

		if (self::has_unsafe_scheme($path)) {
			return false;
		}

		$real = realpath($path);

		// Nothing includeable: the include would fail harmlessly either way.
		if (false === $real) {
			return true;
		}

		$real = wp_normalize_path($real);

		// A block theme is rendered through core's template canvas. That is a
		// fixed core file, not a request-controlled path, so it is always
		// allowed even though it lives outside the theme and plugin roots.
		$canvas = realpath(ABSPATH . WPINC . '/template-canvas.php');

		if (false !== $canvas && wp_normalize_path($canvas) === $real) {
			return true;
		}

		foreach (self::allowed_roots() as $root) {
			if (self::path_is_within($real, $root)) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Theme index.php, used instead of an unsafe path.
	 */
	public static function fallback_template() {
		$stylesheet = get_stylesheet_directory() . '/index.php';

		if (is_readable($stylesheet)) {
			return $stylesheet;
		}

		$template = get_template_directory() . '/index.php';

		if (is_readable($template)) {
			return $template;
		}

		// Block themes ship no index.php; core renders them through the canvas.
		$canvas = ABSPATH . WPINC . '/template-canvas.php';

		if (is_readable($canvas)) {
			return $canvas;
		}

		return $stylesheet;
	}

	/**
	 * Directories a resolved template may live under.
	 *
	 * Stylesheet, template, and core's theme-compat are the theme surface;
	 * the plugin directories keep plugin- and mu-plugin-provided templates
	 * working without opening the door to uploads (never a template location,
	 * and only denied direct HTTP access by the firewall's .htaccess, not to
	 * an include).
	 *
	 * @return string[]
	 */
	private static function allowed_roots() {
		$roots = array(
			get_stylesheet_directory(),
			get_template_directory(),
			ABSPATH . WPINC . '/theme-compat',
			WP_PLUGIN_DIR,
			WPMU_PLUGIN_DIR,
		);

		// Mirror core: a theme in a subdirectory may load templates from its
		// direct parent directory.
		if (str_contains(get_stylesheet(), '/')) {
			$roots[] = dirname(get_stylesheet_directory());
		}

		if (str_contains(get_template(), '/')) {
			$roots[] = dirname(get_template_directory());
		}

		$roots = apply_filters(self::FILTER_ROOTS, $roots);

		$normalized = array();

		foreach ($roots as $root) {
			if (!is_string($root) || '' === $root) {
				continue;
			}

			$real = realpath($root);
			$normalized[] = rtrim(wp_normalize_path(false !== $real ? $real : $root), '/');
		}

		return array_values(array_unique($normalized));
	}

	private static function path_is_within(string $path, string $root): bool {
		return $path === $root || str_starts_with($path, $root . '/');
	}

	public static function defaults() {
		return array(
			'hardening' => array(
				'template_guard' => 1,
			),
		);
	}

	public static function fields() {
		return array(
			array(
				'yuracode-security_hardening_core',
				'template_guard',
				__('Validate template paths', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'hardening.template_guard',
					'tip' => __(
						'Stops a page from loading a template outside your theme and plugin folders (a path-traversal attack in template resolution) and rejects page requests whose slug contains traversal. Normal theme and plugin templates are never affected; a blocked request falls back to your theme. On by default.',
						'yuracode-security',
					),
				),
			),
		);
	}
}
