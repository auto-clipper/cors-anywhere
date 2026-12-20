'use strict';

var dns = require('dns');
var http = require('http');
var https = require('https');
var net = require('net');

// IANA special-purpose IPv4 ranges and multicast are outside public web egress.
var blockedIPv4 = new net.BlockList();
[
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.31.196.0', 24],
  ['192.52.193.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['192.175.48.0', 24],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 3],
].forEach(function(subnet) {
  blockedIPv4.addSubnet(subnet[0], subnet[1], 'ipv4');
});

var globalIPv6 = new net.BlockList();
globalIPv6.addSubnet('2000::', 3, 'ipv6');

// Special-purpose ranges within global unicast, including transition networks.
var blockedIPv6 = new net.BlockList();
[
  ['2001::', 23],
  ['2001:db8::', 32],
  ['2002::', 16],
  ['2620:4f:8000::', 48],
  ['3fff::', 20],
].forEach(function(subnet) {
  blockedIPv6.addSubnet(subnet[0], subnet[1], 'ipv6');
});

function isPublicAddress(address) {
  if (net.isIPv4(address)) {
    return !blockedIPv4.check(address, 'ipv4');
  }
  return net.isIPv6(address) && address.indexOf('%') === -1 &&
    globalIPv6.check(address, 'ipv6') && !blockedIPv6.check(address, 'ipv6');
}

function isAllowed(location) {
  if (!location || location.auth != null || !location.hostname) {
    return false;
  }
  var port = location.protocol === 'https:' ? 443 : 80;
  if ((location.protocol !== 'http:' && location.protocol !== 'https:') ||
      (location.port && Number(location.port) !== port)) {
    return false;
  }

  // Node connects to IP literals without invoking the agent's DNS lookup.
  return net.isIP(location.hostname) ? isPublicAddress(location.hostname) :
    /^[a-z0-9-]+(?:\.[a-z0-9-]+)+\.?$/i.test(location.hostname);
}

function lookup(hostname, options, callback) {
  // Validate all answers and hand those same addresses to the socket. HTTP
  // Host and TLS identity still come from the original hostname.
  dns.lookup(hostname, {all: true}, function(err, addresses) {
    if (err) {
      callback(err);
      return;
    }
    if (!addresses.length || addresses.some(function(answer) { return !isPublicAddress(answer.address); })) {
      var forbidden = new Error('Destination is outside public web egress');
      forbidden.code = 'ERR_PROXY_DESTINATION_FORBIDDEN';
      callback(forbidden);
      return;
    }

    if (options.all) {
      callback(null, addresses);
    } else {
      callback(null, addresses[0].address, addresses[0].family);
    }
  });
}

exports.isAllowed = isAllowed;
exports.agents = {
  'http:': new http.Agent({lookup: lookup}),
  'https:': new https.Agent({lookup: lookup}),
};
