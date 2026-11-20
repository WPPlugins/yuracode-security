(function () {
	'use strict';

	var tabs = document.querySelectorAll('.bollwerk-tab');
	var panels = document.querySelectorAll('.bollwerk-tab-panel');
	var settingsForm = document.getElementById('bollwerk-settings-form');

	function setActive(target) {
		tabs.forEach(function (t) {
			var active = (t.getAttribute('data-tab') === target);
			t.classList.toggle('is-active', active);
			t.setAttribute('aria-selected', active ? 'true' : 'false');
		});

		panels.forEach(function (p) {
			p.classList.toggle('is-active', p.id === 'panel-' + target);
		});

		// Schema panels live inside the settings form; extra tabs (the add-on
		// and any tab the add-on registers) render outside it and have nothing
		// to save, so the form's submit button is hidden with them.
		var panel = document.getElementById('panel-' + target);

		if (settingsForm) {
			settingsForm.style.display = panel && !settingsForm.contains(panel) ? 'none' : '';
		}
	}

	tabs.forEach(function (tab) {
		tab.addEventListener('click', function () {
			var target = tab.getAttribute('data-tab');
			setActive(target);
			syncTabUrl(target);
		});
	});

	// Keep the address bar linkable to the active tab, so the current tab
	// survives reloads and can be shared directly. The form's _wp_http_referer
	// is refreshed too: options.php redirects back to that referer after a
	// save, so leaving it stale bounces the user to the tab WordPress rendered
	// instead of the one they are on.
	function syncTabUrl(target) {
		var url = new URL(window.location.href);

		if (target) {
			url.searchParams.set('bollwerk_tab', target);
		} else {
			url.searchParams.delete('bollwerk_tab');
		}

		var referer = document.querySelector('#bollwerk-settings-form input[name="_wp_http_referer"]');

		if (referer) {
			referer.value = url.toString();
		}

		if (window.history.replaceState) {
			window.history.replaceState(null, '', url.toString());
		}
	}

	// Reconcile on load: after running the integrity check the page reloads
	// with that tab pre-selected server-side, so hide the settings form too.
	var initial = document.querySelector('.bollwerk-tab.is-active');
	if (initial) {
		setActive(initial.getAttribute('data-tab'));
	}

	// The "Enable firewall" switch greys out all firewall sub-toggles (8G
	// categories plus the hardening/upload protections, including add-on
	// sections) while it is off. Values are preserved so re-enabling restores
	// the previous configuration.
	var firewallMaster = document.getElementById('bollwerk_firewall_8g_enabled');

	function syncFirewallToggles() {
		var off = !firewallMaster.checked;

		document.querySelectorAll(
			'#panel-bollwerk_firewall_8g .bollwerk-field, #panel-bollwerk_firewall_hardening .bollwerk-field'
		).forEach(function (field) {
			if (field.querySelector('input') === firewallMaster) {
				return;
			}

			field.classList.toggle('bollwerk-field--disabled', off);
		});
	}

	if (firewallMaster) {
		firewallMaster.addEventListener('change', syncFirewallToggles);
		syncFirewallToggles();
	}

	// A field can declare data-depends-on="<control id>" to grey out while
	// that master toggle is off. Values are preserved (the server keeps the
	// value), so re-enabling the master restores the previous setting. This
	// is the generic form of the firewall block above.
	document.querySelectorAll('.bollwerk-field[data-depends-on]').forEach(function (field) {
		var master = document.getElementById(field.getAttribute('data-depends-on'));

		if (!master) {
			return;
		}

		function sync() {
			field.classList.toggle('bollwerk-field--disabled', !master.checked);
		}

		master.addEventListener('change', sync);
		sync();
	});
})();
