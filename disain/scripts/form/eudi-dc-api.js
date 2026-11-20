(function () {
    // OpenID4VP over the Digital Credentials API with a signed request object (OpenID4VP 1.0, Appendix A).
    const PROTOCOL = 'openid4vp-v1-signed';
    // Longer than the server's worst case, so that a login the server completes is not shown as failed.
    const REQUEST_TIMEOUT_MS = 60000;
    // The user closed the browser's dialog or no wallet answered: the user can try again.
    const DISMISSED_ERRORS = new Set(['NotAllowedError', 'AbortError']);

    const csrfToken = document.querySelector('meta[name="_csrf"]').content;
    const containerEl = document.getElementById('eudiDcApi');
    const buttonEl = document.getElementById('eudiDcApiButton');
    const request = containerEl.getAttribute('data-request');

    function requestCredential() {
        return navigator.credentials.get({
            mediation: 'required',
            digital: {
                requests: [
                    {
                        protocol: PROTOCOL,
                        data: { request: request },
                    },
                ],
            },
        });
    }

    function postJson(path, body) {
        return fetch(path, {
            method: 'POST',
            headers: {
                Accept: 'application/json;charset=UTF-8',
                'Content-Type': 'application/json',
                'X-CSRF-TOKEN': csrfToken,
            },
            body: JSON.stringify(body),
            signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
            credentials: 'include',
        });
    }

    // Browsers have returned the protocol response both as an object and as a JSON string.
    function walletResponseData(credential) {
        const data = credential.data;
        return typeof data === 'string' ? JSON.parse(data) : data;
    }

    async function presentCredential() {
        buttonEl.disabled = true;
        let data;
        try {
            data = walletResponseData(await requestCredential());
        } catch (error) {
            if (DISMISSED_ERRORS.has(error.name)) {
                buttonEl.disabled = false;
            } else {
                await reportCredentialError(error);
            }
            return;
        }

        let response;
        try {
            response = await postJson('/auth/eudi/dc-api/response', {
                response: data?.response,
                error: data?.error,
            });
        } catch (_error) {
            window.showEudiError({});
            return;
        }
        if (response.ok) {
            document.forms['authenticationRedirectForm'].submit();
            return;
        }
        const errorBody = await response.json().catch(() => ({}));
        window.showEudiError(errorBody);
    }

    // The server never answers 2xx: it ends the login and returns the error to show.
    async function reportCredentialError(error) {
        let errorBody = {};
        try {
            const response = await postJson('/auth/eudi/dc-api/error', { name: error.name, message: error.message });
            errorBody = await response.json();
        } catch (_error) {
            // Shown as the generic error.
        }
        window.showEudiError(errorBody);
    }

    buttonEl.addEventListener('click', presentCredential);
})();
