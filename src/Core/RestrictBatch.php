<?php

namespace YuraCodeSecurity\Core;

/**
 * Restrict the REST batch API to users who can edit content.
 *
 * `/batch/v1` runs many virtual requests inside one request and has been the
 * surface for validation/auth-bypass bugs (the 2026 batch desync chain, and
 * others). Core only ever uses it from the block editor, which runs for users
 * with `edit_posts`, and the route is write-only (POST/PUT/PATCH/DELETE, no
 * GET), so nothing public depends on it. Allowing it only for content editors
 * closes the anonymous and subscriber surface without changing the editor.
 */
class RestrictBatch {
	public static function init(array $settings) {
		$hardening = isset($settings['hardening']) ? $settings['hardening'] : array();

		if (empty($hardening['restrict_batch'])) {
			return;
		}

		add_filter('rest_authentication_errors', array(self::class, 'restrict_batch'));
	}

	/**
	 * Deny the batch route to users who cannot edit content; leave every
	 * other route (and any earlier authentication result) untouched.
	 *
	 * @param mixed $result Authentication result from an earlier filter.
	 *
	 * @return mixed
	 */
	public static function restrict_batch($result) {
		if (!empty($result)) {
			return $result;
		}

		$route = isset($GLOBALS['wp']->query_vars['rest_route']) ? $GLOBALS['wp']->query_vars['rest_route'] : null;

		if (!self::is_batch_route($route)) {
			return $result;
		}

		$capability = apply_filters('yuracode_security_batch_capability', 'edit_posts');

		if (current_user_can($capability)) {
			return $result;
		}

		return new \WP_Error(
			'rest_batch_forbidden',
			__('The batch REST API is restricted to users who can edit content.', 'yuracode-security'),
			array(
				'status' => 403,
			),
		);
	}

	/**
	 * Whether a REST route is the batch route (`/batch/v1`, and any future
	 * `/batch/vN`). Normalises a missing leading slash, which core tolerates.
	 *
	 * @param mixed $route REST route from the request.
	 */
	public static function is_batch_route($route) {
		if (!is_string($route) || '' === $route) {
			return false;
		}

		return str_starts_with(ltrim($route, '/'), 'batch/');
	}

	public static function defaults() {
		return array(
			'hardening' => array(
				'restrict_batch' => 1,
			),
		);
	}

	public static function fields() {
		return array(
			array(
				'yuracode-security_hardening_api',
				'restrict_batch',
				__('Restrict the REST batch API', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'hardening.restrict_batch',
					'tip' => __(
						'Allows the /batch/v1 endpoint only for users who can edit content. Batch runs many requests at once and has been abused for validation and authentication bypasses; the block editor is unaffected because it runs for content editors. On by default.',
						'yuracode-security',
					),
				),
			),
		);
	}
}
