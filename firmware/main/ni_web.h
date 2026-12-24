/*
 * Node Inspector — local web server skeleton (stage 1).
 *
 * Endpoints implemented in phase 1:
 *   GET  /api/state              device overview (state, hardware, memory, wifi)
 *   POST /api/control/start      arm this boot and start running
 *   POST /api/control/stop       request a safe wind-down
 *   GET  /api/config             current configuration (admin_pass masked)
 *   POST /api/config             update configuration (validated)
 *
 * Authentication: the admin password from NVS. Until the user sets one the
 * server is open on the LAN (first-boot setup); after setting it, requests
 * must carry the password in the X-Admin-Pass header.
 */
#ifndef NI_WEB_H
#define NI_WEB_H

#ifdef __cplusplus
extern "C" {
#endif

/* Start the HTTP server on port 80. */
void ni_web_start(void);

#ifdef __cplusplus
}
#endif

#endif /* NI_WEB_H */
