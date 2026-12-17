<?php declare(strict_types = 0);
/*
** Copyright (C) 2001-2026 Zabbix SIA
**
** This program is free software: you can redistribute it and/or modify it under the terms of
** the GNU Affero General Public License as published by the Free Software Foundation, version 3.
**
** This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
** without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
** See the GNU Affero General Public License for more details.
**
** You should have received a copy of the GNU Affero General Public License along with this program.
** If not, see <https://www.gnu.org/licenses/>.
**/


/**
 * @var CView $this
 */
?>

<script>
	const view = new class {

		#hostid;
		#mode;
		#rfb = null;
		#screen;
		#status;
		#cad_button;
		#reconnect_button;

		init({hostid, mode}) {
			this.#hostid = hostid;
			this.#mode = mode;
			this.#screen = document.getElementById('remote-desktop-screen');
			this.#status = document.getElementById('remote-desktop-status');
			this.#cad_button = document.getElementById('remote-desktop-cad');
			this.#reconnect_button = document.getElementById('remote-desktop-reconnect');

			document.getElementById('remote-desktop-fullscreen').addEventListener('click', () => {
				if (this.#screen.requestFullscreen) {
					this.#screen.requestFullscreen();
				}
			});

			if (this.#cad_button !== null) {
				this.#cad_button.addEventListener('click', () => {
					if (this.#rfb !== null) {
						this.#rfb.sendCtrlAltDel();
						this.#rfb.focus();
					}
				});
			}

			this.#reconnect_button.addEventListener('click', () => this.#connect());

			const mode_switch = document.getElementById('remote-desktop-mode');

			if (mode_switch !== null) {
				mode_switch.addEventListener('change', (e) => {
					const url = new Curl('zabbix.php');

					url.setArgument('action', 'remote.desktop.view');
					url.setArgument('hostid', this.#hostid);
					url.setArgument('mode', e.target.value);

					location.href = url.getUrl();
				});
			}

			window.addEventListener('beforeunload', () => this.#disconnect());

			this.#connect();
		}

		#connect() {
			this.#disconnect();
			this.#setConnected(false);
			this.#reconnect_button.disabled = true;
			this.#setStatus(<?= json_encode(_('Requesting access...')) ?>);

			const url = new Curl('zabbix.php');

			url.setArgument('action', 'remote.desktop.token');
			url.setArgument(CSRF_TOKEN_NAME, <?= json_encode(CCsrfTokenHelper::get('remote')) ?>);

			fetch(url.getUrl(), {
				method: 'POST',
				headers: {'Content-Type': 'application/json'},
				body: JSON.stringify({hostid: this.#hostid, mode: this.#mode})
			})
				.then((response) => response.json())
				.then((response) => {
					if ('error' in response) {
						throw {error: response.error};
					}

					return import('./js/vendor/novnc/core/rfb.js')
						.then(({default: RFB}) => this.#open(RFB, response.url, response.token));
				})
				.catch((exception) => {
					let message = <?= json_encode(_('Cannot connect to the remote desktop.')) ?>;

					if (typeof exception === 'object' && 'error' in exception) {
						const messages = exception.error.messages ?? [];

						if (messages.length > 0) {
							message = messages.join(' ');
						}
						else if ('title' in exception.error) {
							message = exception.error.title;
						}
					}
					else {
						// Transport errors can include the handshake credentials.
						console.error(message);
					}

					this.#setStatus(message);
					this.#reconnect_button.disabled = false;
				});
		}

		#open(RFB, url, token) {
			this.#setStatus(<?= json_encode(_('Connecting...')) ?>);

			const view_only = this.#mode === 'view';
			const rfb = new RFB(this.#screen, url, {wsProtocols: ['binary', 'zabbix.' + token]});
			let prompt = null;

			// Reason of the failure of this connection attempt, the "disconnect" event that follows must not hide it.
			let failure = null;

			// noVNC ignores the "viewOnly" constructor option, it must be set as a property.
			rfb.viewOnly = view_only;
			rfb.scaleViewport = true;
			rfb.background = '#000';

			rfb.addEventListener('connect', () => {
				this.#setStatus(<?= json_encode(_('Connected')) ?>);
				this.#setConnected(true);

				if (this.#mode !== 'view') {
					rfb.focus();
				}
			});

			rfb.addEventListener('disconnect', (e) => {
				if (this.#rfb !== rfb) {
					return;
				}

				prompt?.close();
				this.#rfb = null;

				if (failure !== null) {
					this.#setStatus(failure);
				}
				else {
					this.#setStatus(e.detail.clean
						? <?= json_encode(_('Disconnected')) ?>
						: <?= json_encode(_('Connection lost')) ?>
					);
				}

				this.#setConnected(false);
				this.#reconnect_button.disabled = false;
			});

			rfb.addEventListener('securityfailure', (e) => {
				failure = <?= json_encode(_('Authentication failed')) ?>
					+ (e.detail.reason ? ': ' + e.detail.reason : '');
				this.#setStatus(failure);
			});

			rfb.addEventListener('credentialsrequired', ({detail}) => {
				if (this.#rfb !== rfb || prompt !== null) {
					return;
				}

				if (detail.types.length !== 1 || detail.types[0] !== 'password') {
					failure = <?= json_encode(_('Unsupported VNC authentication method.')) ?>;
					rfb.disconnect();
					return;
				}

				const dialog = document.createElement('dialog');
				const form = document.createElement('form');
				const label = document.createElement('label');
				const password = document.createElement('input');
				const submit = document.createElement('button');
				const cancel = document.createElement('button');

				label.textContent = <?= json_encode(_('VNC password')) ?>;
				password.type = 'password';
				password.autocomplete = 'off';
				password.required = true;
				label.append(password);
				submit.type = 'submit';
				submit.textContent = <?= json_encode(_('Connect')) ?>;
				cancel.type = 'button';
				cancel.textContent = <?= json_encode(_('Cancel')) ?>;
				cancel.addEventListener('click', () => dialog.close());
				form.addEventListener('submit', (event) => {
					event.preventDefault();
					if (this.#rfb === rfb && dialog.open) {
						rfb.sendCredentials({password: password.value});
						password.value = '';
						dialog.close('sent');
					}
				});
				dialog.addEventListener('close', () => {
					password.value = '';
					dialog.remove();
					prompt = null;
					if (dialog.returnValue !== 'sent' && this.#rfb === rfb) {
						failure = <?= json_encode(_('Authentication cancelled.')) ?>;
						rfb.disconnect();
					}
				});
				form.append(label, submit, cancel);
				dialog.append(form);
				document.body.append(dialog);
				prompt = dialog;
				dialog.showModal();
				password.focus();
			});

			rfb.addEventListener('desktopname', (e) => {
				this.#screen.title = e.detail.name;
			});

			this.#rfb = rfb;
		}

		#disconnect() {
			if (this.#rfb !== null) {
				const rfb = this.#rfb;

				this.#rfb = null;
				rfb.disconnect();
			}
		}

		#setConnected(connected) {
			if (this.#cad_button !== null) {
				this.#cad_button.disabled = !connected;
			}
		}

		#setStatus(text) {
			this.#status.textContent = text;
		}
	};
</script>
