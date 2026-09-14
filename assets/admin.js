(function () {
	'use strict';

	var tabs = document.querySelectorAll('.ycs-tab');
	var panels = document.querySelectorAll('.ycs-tab-panel');
	var settingsForm = document.getElementById('ycs-settings-form');

	function setActive(target) {
		var isIntegrity = (target === 'yuracode-security_integrity');

		tabs.forEach(function (t) {
			var active = (t.getAttribute('data-tab') === target);
			t.classList.toggle('is-active', active);
			t.setAttribute('aria-selected', active ? 'true' : 'false');
		});

		panels.forEach(function (p) {
			p.classList.toggle('is-active', p.id === 'panel-' + target);
		});

		if (settingsForm) {
			settingsForm.style.display = isIntegrity ? 'none' : '';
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
	// survives reloads and can be shared directly.
	function syncTabUrl(target) {
		if (!window.history.replaceState) {
			return;
		}

		var url = new URL(window.location.href);

		if (target) {
			url.searchParams.set('ycs_tab', target);
		} else {
			url.searchParams.delete('ycs_tab');
		}

		window.history.replaceState(null, '', url.toString());
	}

	// Reconcile on load: after running the integrity check the page reloads
	// with that tab pre-selected server-side, so hide the settings form too.
	var initial = document.querySelector('.ycs-tab.is-active');
	if (initial) {
		setActive(initial.getAttribute('data-tab'));
	}

	// The "Enable firewall" switch greys out all firewall sub-toggles (8G
	// categories plus the hardening/upload protections, including add-on
	// sections) while it is off. Values are preserved so re-enabling restores
	// the previous configuration.
	var firewallMaster = document.getElementById('yuracode-security_firewall_8g_enabled');

	function syncFirewallToggles() {
		var off = !firewallMaster.checked;

		document.querySelectorAll(
			'#panel-yuracode-security_firewall_8g .ycs-field, #panel-yuracode-security_firewall_hardening .ycs-field'
		).forEach(function (field) {
			if (field.querySelector('input') === firewallMaster) {
				return;
			}

			field.classList.toggle('ycs-field--disabled', off);
		});
	}

	if (firewallMaster) {
		firewallMaster.addEventListener('change', syncFirewallToggles);
		syncFirewallToggles();
	}
})();
