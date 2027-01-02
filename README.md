# nginx-session

[![Sauce Test Status](https://saucelabs.com/buildstatus/heisz)](https://app.saucelabs.com/u/heisz)


Baseline implementation of an nginx module and session manager to support session-based resource access control.
Illustrates/supports various forms of login, from username/password to full single sign-on, for managing access to
controlled resources.

The intent of this module was to provide a single session management solution for a set of disparate web
applications on a web-site instance.  Contained nginx configuration directives allow for the definition of various
rules for validating the session information and directing it appropriately for the downstream application
instances.

### Security and Options

**A protected server is assumed.**  The connection between the nginx module and the session manager is not
authenticated in either direction.  The manager trusts what nginx sends (session identifiers, the client address,
login tokens and login responses) and nginx trusts the manager's replies (session validity and identity attributes).
Anyone who can connect to the manager endpoint can act as nginx, and anyone who can take over that endpoint (such as
binding the TCP port while the manager is stopped or restarting) can act as the manager and grant access as any user.
The design relies on the host and the network being properly controlled:

* Limit the accounts on the nginx/manager host to trusted administrators and the service users, and do not run
  untrusted code (or other users' applications) on it.
* Keep the manager TCP listener on the loopback interface (the default) or a private network protected by firewall
  rules, never reachable from untrusted networks.
* When nginx and the manager are on the same host, prefer the Unix domain socket (`unix:<path>` for `bindAddress`)
  with `socketGroup` set to the group of the nginx workers.  Place the socket in a directory that only root (or the
  manager user) can write to.  The manager warns that the directory is "externally writable, impersonable"
  otherwise; treat that warning as an error, as the manager adjusts the permissions of the socket file by name.

**Some protections are options that are not forced**, so that a development or test setup can run without HTTPS or
an external identity provider.  These must only be left out for testing, never in production:

* `session_login_cookie`: binds an external (SAML) login to the browser that started it.  Without it, the response
  from the identity provider is accepted from any browser, which allows login CSRF (an attacker logging a victim
  into the attacker's account).  It requires HTTPS.
* `session_cookie_flags`: there are no default attributes for the session cookie.  In production set at least
  `HttpOnly Secure SameSite=Lax`, so that the session identifier is not readable by page scripts or sent over plain
  HTTP.
* `insecureNoSignature` (manager profile): disables the validation of the identity provider signature, so that any
  login response is accepted.  For testing only.

For example, at the server level:

```
session_cookie sid;
session_cookie_flags HttpOnly Secure SameSite=Lax;
session_login_cookie sid_login;
```

See [CONFIG.md](CONFIG.md) for the full details of the module directives and `manager/ngxsessmgr.cfg` for the
manager options.

### Current Status

[![Sauce Test Status](https://saucelabs.com/browser-matrix/heisz.svg)](https://saucelabs.com/u/heisz)

### Acknowledgements and Thanks

<a href="https://saucelabs.com"><img height="60" src="https://www.heisz.org/images/saucepowered.svg" alt="Powered by SauceLabs"></a></br>
Cross-browser Testing Platform and Open Source :heart: Provided by [Sauce Labs](https://saucelabs.com).

### License

[MIT](/LICENSE?raw=true)
