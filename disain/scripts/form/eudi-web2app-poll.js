(function () {
    const POLL_INTERVAL_MS = 1000;
    /* Longer than the longest time the server may take to answer: it asks the verifier, which by default may take 20
     *  seconds (5 for a pooled connection, 5 to connect, 10 to read), and answers PENDING when the verifier fails. */
    const REQUEST_TIMEOUT_MS = 25000;
    const RETRYABLE_HTTP_STATUS_CODES = new Set([408, 502, 503, 504]);
    /* Leaves room for a retry after a poll that timed out. */
    const MAX_RETRY_DURATION_MS = 60000;

    const waitEl = document.getElementById('eudiWeb2AppWait');
    const completedEl = document.getElementById('eudiWeb2AppCompleted');
    const endedEl = document.getElementById('eudiWeb2AppEnded');

    /* Ties the polls to the login of this page: another login started later in this browser must not be affected. */
    const pollToken = waitEl.dataset.pollToken;

    let stopped = false;
    let pollInFlight = false;
    let nextPollTimeout = null;
    let firstRetryMs = null;

    function pollStatus() {
        return fetch(`/auth/eudi/web2app/poll?pollToken=${encodeURIComponent(pollToken)}`, {
            headers: {
                Accept: 'application/json;charset=UTF-8',
            },
            signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
            credentials: 'include',
        });
    }

    function stopWithError(error) {
        stopped = true;
        window.showEudiError(error);
    }

    function stopWithMessage(messageEl) {
        stopped = true;
        waitEl.classList.add('hidden');
        messageEl.classList.remove('hidden');
    }

    function scheduleNextPoll(pollStartMs) {
        const pollDurationMs = Date.now() - pollStartMs;
        nextPollTimeout = setTimeout(doPoll, Math.max(0, POLL_INTERVAL_MS - pollDurationMs));
    }

    /* A poll that got no answer says nothing about the login, which the callback may still complete. Polls are
     *  dropped and timers are paused while the wallet app is in front of the browser, so only the time the page is
     *  visible counts towards giving up. */
    function scheduleRetry(pollStartMs) {
        const now = Date.now();
        if (document.visibilityState !== 'visible') {
            firstRetryMs = null;
        } else if (firstRetryMs === null) {
            firstRetryMs = now;
        } else if (now - firstRetryMs >= MAX_RETRY_DURATION_MS) {
            stopWithError({});
            return;
        }
        scheduleNextPoll(pollStartMs);
    }

    function handleStatus(body, pollStartMs) {
        if (body?.status === 'PENDING') {
            firstRetryMs = null;
            scheduleNextPoll(pollStartMs);
        } else if (body?.status === 'COMPLETED') {
            stopWithMessage(completedEl);
        } else if (body?.status === 'ENDED') {
            stopWithMessage(endedEl);
        } else {
            stopWithError({});
        }
    }

    async function readErrorBody(response) {
        const errorBody = await response.json().catch((_) => null);
        return errorBody != null && typeof errorBody === 'object' ? errorBody : {};
    }

    /* TARA itself answers 502 when the verifier fails, and has ended the login by then: a retry would only find that
     *  the session is gone and hide the error. Only an answer that is not TARA's own, such as that of a proxy in front
     *  of it, says nothing about the login. TARA's errors always carry an incident number. */
    function isTaraError(errorBody) {
        return errorBody.incident_nr != null;
    }

    /* At most one request at a time: a poll asked for while one is in flight is left to the next one it schedules. */
    async function doPoll() {
        if (stopped || pollInFlight) {
            return;
        }
        pollInFlight = true;
        const pollStartMs = Date.now();
        try {
            let response;
            try {
                response = await pollStatus();
            } catch (fetchError) {
                // Network errors and request timeouts are treated as transient — retry within the allowed window.
                scheduleRetry(pollStartMs);
                return;
            }

            if (!response.ok) {
                const errorBody = await readErrorBody(response);
                if (RETRYABLE_HTTP_STATUS_CODES.has(response.status) && !isTaraError(errorBody)) {
                    scheduleRetry(pollStartMs);
                } else {
                    stopWithError(errorBody);
                }
                return;
            }

            let body;
            try {
                body = await response.json();
            } catch (bodyError) {
                // The connection was lost or the request timed out before the whole answer arrived.
                scheduleRetry(pollStartMs);
                return;
            }
            handleStatus(body, pollStartMs);
        } catch (error) {
            // If any kind of unexpected JS Error is thrown, we don't want to display the technical message.
            stopWithError({});
        } finally {
            pollInFlight = false;
        }
    }

    document.addEventListener('visibilitychange', function () {
        // Failed polls from before the page was hidden do not count against the one made now.
        firstRetryMs = null;
        if (document.visibilityState !== 'visible' || stopped) {
            return;
        }
        clearTimeout(nextPollTimeout);
        doPoll();
    });

    doPoll();
})();
