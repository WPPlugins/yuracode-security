<?php

namespace Bollwerk\Admin;

/**
 * "Bollwerk Pro" tab and the Plugins-row link.
 *
 * The free plugin's only promotion surface. The tab is state-aware through
 * the `bollwerk_addon_state` filter, which the add-on answers with:
 *
 *     array('status' => 'active'|'inactive', 'url' => '<manage url>')
 *
 * An empty or unknown status means "not installed", and an empty URL falls
 * back to the store. The base therefore never names the add-on's page slug,
 * option keys, or classes; the dependency points one way only.
 */
class AddOn {
	const TAB = 'bollwerk_addon';
	const URL = 'https://bollwerk.yuraco.de/';

	public static function init() {
		add_filter('plugin_action_links_' . plugin_basename(BOLLWERK_FILE), array(self::class, 'action_links'));
	}

	/**
	 * Extra-tab schema, as read by SettingsPage::render_extra_panels().
	 */
	public static function tab() {
		return array(
			'title' => __('Bollwerk Pro', 'yuracode-security'),
			'render' => array(self::class, 'render'),
		);
	}

	/**
	 * Add-on state as reported by the add-on itself.
	 *
	 * @return array{status: string, url: string}
	 */
	public static function state() {
		$state = apply_filters('bollwerk_addon_state', array());
		$state = is_array($state) ? $state : array();
		$status = isset($state['status']) ? (string) $state['status'] : '';
		$url = isset($state['url']) ? (string) $state['url'] : '';

		if (!in_array($status, array('active', 'inactive'), true)) {
			$status = '';
		}

		return array('status' => $status, 'url' => $url);
	}

	/**
	 * Plugins-screen row link. WordPress calls this only on that screen.
	 *
	 * @param string[] $links Existing row actions.
	 * @return string[]
	 */
	public static function action_links($links) {
		$links[] =
			'<a href="' . esc_url(self::tab_url()) . '">' . esc_html__('Bollwerk Pro', 'yuracode-security') . '</a>';

		return $links;
	}

	public static function render() {
		$state = self::state();
		$active = 'active' === $state['status'];
		$url = '' !== $state['url'] ? $state['url'] : self::URL;
		$description = __(
			'Bollwerk Pro is a separate, paid add-on for sites that need advanced protection. Everything on this page works without it.',
			'yuracode-security',
		);

		if ('' !== $state['status'] && !$active) {
			$description = __(
				'Bollwerk Pro is installed, but its license is not active. Activate it to unlock its features.',
				'yuracode-security',
			);
		}

		if ($active) {
			$description = __('Bollwerk Pro is installed and active.', 'yuracode-security');
		}
		?>
		<div class="bollwerk-card">
			<div class="bollwerk-card__head">
				<h2><?php esc_html_e('Bollwerk Pro add-on', 'yuracode-security'); ?></h2>
				<p class="description"><?php echo esc_html($description); ?></p>
			</div>

			<?php if (!$active): ?>
				<ul class="bollwerk-addon-features">
					<li><?php esc_html_e('Authenticator-app two-factor login', 'yuracode-security'); ?></li>
					<li><?php esc_html_e('A custom login URL', 'yuracode-security'); ?></li>
					<li><?php esc_html_e('Email address obfuscation', 'yuracode-security'); ?></li>
					<li><?php esc_html_e(
						'REST API restriction and user-enumeration protection',
						'yuracode-security',
					); ?></li>
					<li><?php esc_html_e('AI scraper blocking', 'yuracode-security'); ?></li>
					<li><?php esc_html_e('Core file-integrity monitoring', 'yuracode-security'); ?></li>
				</ul>
			<?php endif; ?>

			<p class="bollwerk-addon-actions">
				<a class="button button-secondary" href="<?php echo esc_url(
					$url,
				); ?>"><?php echo esc_html(self::button_label($state['status'])); ?></a>
			</p>
		</div>
		<?php
	}

	private static function button_label($status) {
		if ('active' === $status) {
			return __('Manage license', 'yuracode-security');
		}

		if ('inactive' === $status) {
			return __('Activate license', 'yuracode-security');
		}

		return __('See the add-on', 'yuracode-security');
	}

	private static function tab_url() {
		return add_query_arg(array(
			'page' => SettingsPage::PAGE,
			'bollwerk_tab' => self::TAB,
		), admin_url('options-general.php'));
	}
}
