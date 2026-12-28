'use strict';
'require view';
'require uci';

/* Stock LuCI fallback view for luci-rs-terminal.
 * Shadowed natively when running under luci-rs via terminal.json `replaces`.
 * Never uses plaintext HTTP mixed-content iframes like stock luci-app-ttyd. */
return view.extend({
	load: function() {
		return uci.load('luci-rs-terminal');
	},

	render: function() {
		var enabled = uci.get_bool('luci-rs-terminal', 'standalone', 'enabled');
		var tlsListen = uci.get('luci-rs-terminal', 'standalone', 'tls_listen') || '';
		var unixSock = uci.get('luci-rs-terminal', 'standalone', 'unix_socket') || '';

		if (!enabled) {
			return E('div', { 'class': 'cbi-map' }, [
				E('h2', {}, _('Terminal (luci-rs-terminal)')),
				E('div', { 'class': 'alert-message warning' }, [
					/* In an array: a plain string is taken as HTML, "<router>" as a tag. */
					E('p', {}, [ _(
						'luci-rs-terminal is running in zero-TCP Unix-socket mode for luci-rs. ' +
						'Open the terminal from luci-rs (https://<router>:8443), or enable ' +
						'the mandatory-TLS standalone fallback in /etc/config/luci-rs-terminal.'
					) ])
				])
			]);
		}

		var warning = function(text) {
			return E('div', { 'class': 'cbi-map' }, [
				E('h2', {}, _('Terminal (luci-rs-terminal)')),
				E('div', { 'class': 'alert-message warning' }, [ text ])
			]);
		};

		var targetUrl = null, embed = false;
		if (unixSock && window.location.protocol !== 'https:') {
			/* The daemon refuses every sign-in from a plain HTTP page. */
			return warning(_('The terminal works only over HTTPS. Open this page with https://.'));
		} else if (unixSock) {
			/* Reverse-proxy mode (nginx/caddy on same HTTPS origin) */
			targetUrl = '/luci-rs-terminal/';
			embed = true;
		} else if (/^(127\.|\[::1\])/.test(tlsListen)) {
			return warning(_(
				'tls_listen is a loopback address, so a browser cannot reach the terminal. ' +
				'Set it to an address of this device, for example 0.0.0.0:7682.'
			));
		} else if (tlsListen) {
			var portMatch = tlsListen.match(/:(\d+)$/);
			if (portMatch) {
				targetUrl = 'https://' + window.location.hostname + ':' + portMatch[1] + '/';
			}
		}

		if (!targetUrl) {
			return E('div', { 'class': 'cbi-map' }, [
				E('h2', {}, _('Terminal (luci-rs-terminal)')),
				E('div', { 'class': 'alert-message error' }, _(
					'Standalone fallback is enabled, but neither unix_socket nor tls_listen is configured.'
				))
			]);
		}

		return E('div', { 'class': 'cbi-map' }, [
			E('div', { 'style': 'display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;' }, [
				E('h2', { 'style': 'margin:0;' }, _('Terminal (HTTPS/WSS Standalone Fallback)')),
				E('a', {
					'class': 'btn cbi-button cbi-button-action',
					'href': targetUrl,
					'target': '_blank',
					'rel': 'noopener noreferrer'
				}, embed ? _('Open Fullscreen') : _('Open Terminal'))
			]),
			/* The daemon answers with "frame-ancestors 'self'": only a page of
			 * the same origin (scheme, host and port) may frame it. */
			embed ? E('iframe', {
				'src': targetUrl,
				'sandbox': 'allow-scripts allow-same-origin allow-forms',
				'style': 'width:100%;height:75vh;border:1px solid #334155;border-radius:8px;background:#11151d;'
			}) : E('p', {}, _(
				'The terminal has its own HTTPS address and opens in a new tab. ' +
				'The browser may ask once to accept its certificate.'
			))
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
