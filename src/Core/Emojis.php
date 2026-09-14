<?php

namespace YuraCodeSecurity\Core;

class Emojis {
	public static function init(array $settings) {
		$hardening = isset($settings['hardening']) ? $settings['hardening'] : array();

		if (empty($hardening['disable_emojis'])) {
			return;
		}

		remove_action('wp_head', 'print_emoji_detection_script', 7);
		remove_action('admin_print_scripts', 'print_emoji_detection_script');
		remove_action('wp_print_styles', 'print_emoji_styles');
		remove_action('admin_print_styles', 'print_emoji_styles');
		remove_filter('the_content_feed', 'wp_staticize_emoji');
		remove_filter('comment_text_rss', 'wp_staticize_emoji');
		remove_filter('wp_mail', 'wp_staticize_emoji_for_email');
		add_filter('tiny_mce_plugins', array(self::class, 'disable_emojis_tinymce'));
		add_filter('emoji_svg_url', '__return_false');
		add_filter('wp_resource_hints', array(self::class, 'disable_emojis_remove_dns_prefetch'), 10, 2);
	}

	public static function defaults() {
		return array(
			'hardening' => array(
				'disable_emojis' => 1,
			),
		);
	}

	public static function fields() {
		return array(
			array(
				'yuracode-security_hardening_frontend',
				'disable_emojis',
				__('Disable emojis', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'hardening.disable_emojis',
					'tip' => __(
						'Removes the emoji script and styles, saving a request and a tracking vector. On by default; turn it off if you rely on the emoji picker or emoji rendering.',
						'yuracode-security',
					),
				),
			),
		);
	}

	public static function disable_emojis_tinymce($plugins) {
		if (is_array($plugins)) {
			return array_diff($plugins, array('wpemoji'));
		}

		return array();
	}

	public static function disable_emojis_remove_dns_prefetch($urls, $relation_type) {
		if ('dns-prefetch' === $relation_type) {
			foreach ($urls as $key => $url) {
				// phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- the s.w.org string is matched to REMOVE a remote prefetch, not to offload content.
				if (str_contains($url, 's.w.org/images/core/emoji/')) {
					unset($urls[$key]);
				}
			}
		}

		return $urls;
	}
}
