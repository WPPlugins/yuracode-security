<?php

namespace YuraCodeSecurity\Core;

use YuraCodeSecurity\Helper\Headers;

class Comments {
	public static function init(array $settings) {
		$hardening = isset($settings['hardening']) ? $settings['hardening'] : array();

		if (empty($hardening['disable_comments'])) {
			return;
		}

		// Stop new comments and trackbacks everywhere.
		add_filter('comments_open', '__return_false', 20);
		add_filter('pings_open', '__return_false', 20);
		add_filter('default_comment_status', array(self::class, 'return_closed'));
		add_filter('default_ping_status', array(self::class, 'return_closed'));
		add_filter('pre_option_default_pingback_flag', '__return_zero');

		// Remove the pingback header.
		add_filter('wp_headers', array(Headers::class, 'remove_pingback'));

		// Hide existing comments and their counts.
		add_filter('comments_array', '__return_empty_array', 20, 2);
		add_filter('get_comments_number', '__return_zero', 20, 2);

		// Blank the comments template so the section disappears.
		add_filter('comments_template', array(self::class, 'dummy_comments_template'), 20);

		// Comment feeds.
		add_filter('feed_links_show_comments_feed', '__return_false');
		add_action('template_redirect', array(self::class, 'block_comment_feed'), 9);

		// REST: block comments except block notes (WordPress 6.9+).
		add_filter('rest_pre_dispatch', array(self::class, 'restrict_rest_comments'), 10, 3);

		// XML-RPC: remove the comment-creation method.
		add_filter('xmlrpc_methods', array(self::class, 'disable_xmlrpc_comments'));

		// Admin UI.
		add_action('init', array(self::class, 'remove_comment_support'), 20);
		add_action('widgets_init', array(self::class, 'disable_recent_comments_widget'));
		add_action('wp_dashboard_setup', array(self::class, 'remove_dashboard_comments'));
		add_action('admin_menu', array(self::class, 'remove_comments_menu'));
		add_action('admin_init', array(self::class, 'block_comment_admin_pages'));
		add_action('admin_bar_menu', array(self::class, 'remove_comments_admin_bar'), 999);
	}

	public static function defaults() {
		return array(
			'hardening' => array(
				'disable_comments' => 0,
			),
		);
	}

	public static function fields() {
		return array(
			array(
				'yuracode-security_hardening_core',
				'disable_comments',
				__('Disable comments', 'yuracode-security'),
				'checkbox',
				array(
					'path' => 'hardening.disable_comments',
					'tip' => __(
						"Disables comments and trackbacks across the whole site and hides the Comments admin menu. Off by default because many sites use comments; enable it if you don't need them.",
						'yuracode-security',
					),
				),
			),
		);
	}

	public static function return_closed() {
		return 'closed';
	}

	public static function dummy_comments_template() {
		return YURACODESECURITY_DIR . 'templates/comments.php';
	}

	public static function block_comment_feed() {
		if (is_comment_feed()) {
			wp_die(esc_html__('Comments are closed.', 'yuracode-security'), '', array('response' => 403));
		}
	}

	public static function restrict_rest_comments($result, $server, $request) {
		if (!str_contains($request->get_route(), '/wp/v2/comments')) {
			return $result;
		}

		if (self::is_note_request($request)) {
			return $result;
		}

		return new \WP_Error('rest_comments_disabled', __('Comments are disabled.', 'yuracode-security'), array(
			'status' => 403,
		));
	}

	private static function is_note_request($request) {
		if ('note' === $request->get_param('type')) {
			return true;
		}

		$comment_id = $request->get_param('id');

		if ($comment_id) {
			$comment = get_comment($comment_id);

			if ($comment instanceof \WP_Comment && 'note' === $comment->comment_type) {
				return true;
			}
		}

		return false;
	}

	public static function disable_xmlrpc_comments($methods) {
		unset($methods['wp.newComment']);

		return $methods;
	}

	public static function remove_comment_support() {
		foreach (get_post_types() as $type) {
			if (post_type_supports($type, 'comments')) {
				remove_post_type_support($type, 'comments');
			}

			if (post_type_supports($type, 'trackbacks')) {
				remove_post_type_support($type, 'trackbacks');
			}
		}
	}

	public static function disable_recent_comments_widget() {
		unregister_widget('WP_Widget_Recent_Comments');
		add_filter('show_recent_comments_widget_style', '__return_false');
	}

	public static function remove_dashboard_comments() {
		remove_meta_box('dashboard_recent_comments', 'dashboard', 'normal');
	}

	public static function remove_comments_menu() {
		remove_menu_page('edit-comments.php');
	}

	public static function block_comment_admin_pages() {
		global $pagenow;

		if ('comment.php' === $pagenow || 'edit-comments.php' === $pagenow) {
			wp_die(esc_html__('Comments are closed.', 'yuracode-security'), '', array('response' => 403));
		}
	}

	public static function remove_comments_admin_bar($wp_admin_bar) {
		$wp_admin_bar->remove_node('comments');
	}
}
