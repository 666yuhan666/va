import assertString from './util/assertString';
import includes from './util/includesString';

import isFQDN from './isFQDN';
import isIP from './isIP';
import merge from './util/merge';

/*
options for isURL method

protocols - valid protocols can be modified with this option.
require_tld - If set to false isURL will not check if the URL's host includes a top-level domain.
require_protocol - if set to true isURL will return false if protocol is not present in the URL.
require_host - if set to false isURL will not check if host is present in the URL.
require_port - if set to true isURL will check if port is present in the URL.
require_valid_protocol - isURL will check if the URL's protocol is present in the protocols option.
allow_underscores - if set to true, the validator will allow underscores in the URL.
host_whitelist - if set to an array of strings or regexp, and the domain matches none of the strings
                 defined in it, the validation fails.
host_blacklist - if set to an array of strings or regexp, and the domain matches any of the strings
                 defined in it, the validation fails.
allow_trailing_dot - if set to true, the validator will allow the domain to end with
                     a `.` character.
allow_protocol_relative_urls - if set to true protocol relative URLs will be allowed.
allow_fragments - if set to false isURL will return false if fragments are present.
allow_query_components - if set to false isURL will return false if query components are present.
disallow_auth - if set to true, the validator will fail if the URL contains an authentication
                component, e.g. `http://username:password@example.com`
validate_length - if set to false isURL will skip string length validation. `max_allowed_length`
                  will be ignored if this is set as `false`.
max_allowed_length - if set, isURL will not allow URLs longer than the specified value (default is
                     2084 that IE maximum URL length).

*/

const default_url_options = {
  protocols: ['http', 'https', 'ftp'],
  require_tld: true,
  require_protocol: false,
  require_host: true,
  require_port: false,
  require_valid_protocol: true,
  allow_underscores: false,
  allow_trailing_dot: false,
  allow_protocol_relative_urls: false,
  allow_fragments: true,
  allow_query_components: true,
  validate_length: true,
  max_allowed_length: 2084,
};

const wrapped_ipv6 = /^\[([^\]]+)\](?::([0-9]+))?$/;

function containsInvalidChars(url) {
  if (/\s/.test(url)) {
    return true;
  }
  if (/[<>]/.test(url)) {
    return true;
  }
  for (let i = 0; i < url.length; i++) {
    const charCode = url.charCodeAt(i);
    if (charCode <= 31 || charCode === 127) {
      return true;
    }
  }
  return false;
}

function isValidPort(portStr) {
  if (!portStr || portStr.length === 0) {
    return false;
  }
  if (!/^[0-9]+$/.test(portStr)) {
    return false;
  }
  const port = parseInt(portStr, 10);
  return port > 0 && port <= 65535;
}

function validateUserinfo(userinfo) {
  if (userinfo === null || userinfo === undefined) {
    return true;
  }
  if (userinfo === '') {
    return false;
  }
  const colonCount = (userinfo.match(/:/g) || []).length;
  if (colonCount > 1) {
    return false;
  }
  if (colonCount === 1) {
    const parts = userinfo.split(':');
    if (parts[0] === '' && parts[1] === '') {
      return false;
    }
  }
  return true;
}

function isRegExp(obj) {
  return Object.prototype.toString.call(obj) === '[object RegExp]';
}

function domainToASCII(domain) {
  try {
    return new URL(`http://${domain}`).hostname;
  } catch (e) {
    return domain;
  }
}

function getHostVariants(host) {
  const variants = new Set([host]);

  try {
    const ascii = domainToASCII(host);
    if (ascii !== host && ascii) {
      variants.add(ascii);
    }
  } catch (e) { /* ignore */ }

  return Array.from(variants);
}

function checkHostWithIDN(host, matches) {
  const hostVariants = getHostVariants(host);

  for (let i = 0; i < matches.length; i++) {
    const match = matches[i];

    if (isRegExp(match)) {
      for (let hv = 0; hv < hostVariants.length; hv++) {
        if (match.test(hostVariants[hv])) {
          return true;
        }
      }
    } else {
      const matchVariants = getHostVariants(match);

      for (let hv = 0; hv < hostVariants.length; hv++) {
        const hostVariant = hostVariants[hv];

        for (let mv = 0; mv < matchVariants.length; mv++) {
          if (hostVariant === matchVariants[mv]) {
            return true;
          }
        }
      }
    }
  }

  return false;
}

function parseURLAndValidate(url, options) {
  let protocol, auth, host, hostname, port_str, split, ipv6;

  split = url.split('#');
  url = split.shift();

  split = url.split('?');
  url = split.shift();

  const protocol_match = url.match(/^([a-z][a-z0-9+\-.]*):/i);
  let had_explicit_protocol = false;

  const cleanUpProtocol = (potential_protocol) => {
    had_explicit_protocol = true;
    protocol = potential_protocol.toLowerCase();

    if (options.require_valid_protocol && options.protocols.indexOf(protocol) === -1) {
      return false;
    }

    return url.substring(protocol_match[0].length);
  };

  if (protocol_match) {
    const potential_protocol = protocol_match[1];
    const after_colon = url.substring(protocol_match[0].length);

    const starts_with_slashes = after_colon.slice(0, 2) === '//';

    if (!starts_with_slashes) {
      const first_slash_position = after_colon.indexOf('/');
      const before_slash = first_slash_position === -1
        ? after_colon
        : after_colon.substring(0, first_slash_position);
      const at_position = before_slash.indexOf('@');

      if (at_position !== -1) {
        const before_at = before_slash.substring(0, at_position);
        const valid_auth_regex = /^[a-zA-Z0-9\-_.%:]*$/;
        const is_valid_auth = valid_auth_regex.test(before_at);
        const has_encoded_content = /%[0-9a-fA-F]{2}/.test(before_at);

        if (is_valid_auth && !has_encoded_content) {
          if (options.require_protocol) {
            return false;
          }
        } else {
          url = cleanUpProtocol(potential_protocol);

          if (url === false) {
            return false;
          }
        }
      } else {
        const looks_like_port = /^[0-9]/.test(after_colon);

        if (looks_like_port) {
          if (options.require_protocol) {
            return false;
          }
        } else {
          url = cleanUpProtocol(potential_protocol);

          if (url === false) {
            return false;
          }
        }
      }
    } else {
      url = cleanUpProtocol(potential_protocol);

      if (url === false) {
        return false;
      }
    }
  } else if (options.require_protocol) {
    return false;
  }

  if (url.slice(0, 2) === '//') {
    if (!had_explicit_protocol && !options.allow_protocol_relative_urls) {
      return false;
    }

    url = url.slice(2);
  }

  if (url === '') {
    return false;
  }

  split = url.split('/');
  url = split.shift();

  if (url === '' && !options.require_host) {
    return true;
  }

  split = url.split('@');
  if (split.length > 1) {
    if (options.disallow_auth) {
      return false;
    }
    if (split[0] === '') {
      return false;
    }
    auth = split.shift();
    if (!validateUserinfo(auth)) {
      return false;
    }
  }
  hostname = split.join('@');

  port_str = null;
  ipv6 = null;
  const ipv6_match = hostname.match(wrapped_ipv6);
  if (ipv6_match) {
    host = '';
    ipv6 = ipv6_match[1];
    port_str = ipv6_match[2] || null;
  } else {
    const last_colon_index = hostname.lastIndexOf(':');
    const bracket_index = hostname.indexOf('[');

    if (last_colon_index !== -1 && bracket_index === -1) {
      const potential_port = hostname.substring(last_colon_index + 1);
      if (potential_port.length === 0 || /^[0-9]*$/.test(potential_port)) {
        port_str = potential_port.length === 0 ? null : potential_port;
        host = hostname.substring(0, last_colon_index);
      } else {
        host = hostname;
      }
    } else {
      host = hostname;
    }
  }

  if (port_str !== null && port_str.length > 0) {
    if (!isValidPort(port_str)) {
      return false;
    }
  } else if (options.require_port) {
    return false;
  }

  if (options.host_whitelist) {
    const hostForCheck = host || ipv6;
    return checkHostWithIDN(hostForCheck, options.host_whitelist);
  }

  if (host === '' && !options.require_host) {
    return true;
  }

  if (!isIP(host) && !isFQDN(host, options) && (!ipv6 || !isIP(ipv6, 6))) {
    return false;
  }

  host = host || ipv6;

  if (options.host_blacklist) {
    if (checkHostWithIDN(host, options.host_blacklist)) {
      return false;
    }
  }

  return true;
}

export default function isURL(url, options) {
  assertString(url);
  if (!url || containsInvalidChars(url)) {
    return false;
  }
  if (url.indexOf('mailto:') === 0) {
    return false;
  }
  options = merge(options, default_url_options);

  if (options.validate_length && url.length > options.max_allowed_length) {
    return false;
  }

  if (!options.allow_fragments && includes(url, '#')) {
    return false;
  }

  if (!options.allow_query_components && (includes(url, '?') || includes(url, '&'))) {
    return false;
  }

  return parseURLAndValidate(url, options);
}
