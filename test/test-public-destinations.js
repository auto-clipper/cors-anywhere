/* eslint-env mocha */
require('./setup');

var assert = require('assert');
var dns = require('dns');
var url = require('url');
var nock = require('nock');
var request = require('supertest');
var createServer = require('../').createServer;
var publicDestinations = require('../lib/public-destinations');

describe('Public destinations', function() {
  it('accepts public hostnames and addresses on standard HTTP and HTTPS ports', function() {
    [
      'https://images.example.com/a.gif',
      'https://images.example.com:443/a.gif',
      'http://images.example.com:80/a.gif',
      'https://1.1.1.1/a.gif',
      'https://[2606:4700:4700::1111]/a.gif',
    ].forEach(function(destination) {
      assert.ok(publicDestinations.isAllowed(url.parse(destination)));
    });
  });

  it('rejects nonpublic addresses and destinations outside standard web egress', function() {
    [
      'http://127.0.0.1/',
      'http://10.0.0.1/',
      'http://100.64.0.1/',
      'http://169.254.0.1/',
      'http://[::1]/',
      'http://[fc00::1]/',
      'http://[fe80::1]/',
      'http://[2001:db8::1]/',
      'https://images.example.com:8443/a.gif',
      'ftp://images.example.com/a.gif',
    ].forEach(function(destination) {
      assert.ok(!publicDestinations.isAllowed(url.parse(destination)));
    });
  });

  describe('Connection DNS lookup', function() {
    var originalLookup = dns.lookup;

    afterEach(function() {
      dns.lookup = originalLookup;
    });

    it('passes the validated IPv4 and IPv6 answers directly to the agent', function(done) {
      var addresses = [
        {address: '1.1.1.1', family: 4},
        {address: '2606:4700:4700::1111', family: 6},
      ];
      dns.lookup = function(hostname, options, callback) {
        assert.strictEqual(hostname, 'images.example.com');
        assert.strictEqual(options.all, true);
        callback(null, addresses);
      };
      publicDestinations.agents['https:'].options.lookup('images.example.com', {all: true}, function(err, result) {
        assert.ifError(err);
        assert.strictEqual(result, addresses);
        done();
      });
    });

    it('selects a single validated answer when the agent requests one', function(done) {
      dns.lookup = function(hostname, options, callback) {
        callback(null, [{address: '1.1.1.1', family: 4}]);
      };
      publicDestinations.agents['http:'].options.lookup('images.example.com', {}, function(err, address, family) {
        assert.ifError(err);
        assert.strictEqual(address, '1.1.1.1');
        assert.strictEqual(family, 4);
        done();
      });
    });

    it('fails closed if any answer is outside public egress', function(done) {
      dns.lookup = function(hostname, options, callback) {
        callback(null, [
          {address: '1.1.1.1', family: 4},
          {address: '10.0.0.1', family: 4},
        ]);
      };
      publicDestinations.agents['https:'].options.lookup('images.example.com', {all: true}, function(err, result) {
        assert.strictEqual(err && err.code, 'ERR_PROXY_DESTINATION_FORBIDDEN');
        assert.strictEqual(result, undefined);
        done();
      });
    });
  });

  it('keeps credentials out of cross-origin media redirects', function(done) {
    nock('https://video.example.com')
      .get('/file')
      .reply(302, '', {Location: 'https://cdn.example.com/part'});
    nock('https://cdn.example.com')
      .get('/part')
      .reply(function() {
        var headers = this.req.headers;
        return [headers.authorization || headers.cookie || headers['proxy-authorization'] ? 400 : 200, 'ok'];
      });
    request(createServer({publicDestinationsOnly: true}))
      .get('/video.example.com:443/file')
      .set('Authorization', 'test-value')
      .set('Proxy-Authorization', 'test-value')
      .set('Cookie', 'example=value')
      .expect(200, 'ok', done);
  });

  it('rejects a nonpublic redirect before contacting the next host', function(done) {
    var upstream = nock('https://images.example.com')
      .get('/redirect')
      .reply(302, '', {Location: 'http://192.0.2.1/file'});
    var blocked = nock('http://192.0.2.1').get('/file').reply(200, 'unexpected');
    var server = createServer({publicDestinationsOnly: true});
    request(server)
      .get('/images.example.com:443/redirect')
      .set('Origin', 'https://app.example.com')
      .expect('Access-Control-Allow-Origin', '*')
      .expect(403, function(err) {
        assert.ifError(err);
        upstream.done();
        assert.strictEqual(blocked.isDone(), false);
        nock.removeInterceptor(blocked.interceptors[0]);
        done();
      });
  });

  it('passes byte ranges through a public HTTPS media request', function(done) {
    var media = nock('https://media.example.com', {reqheaders: {range: 'bytes=0-3'}})
      .get('/movie.mp4')
      .reply(206, 'test', {'Content-Range': 'bytes 0-3/128', 'Content-Type': 'video/mp4'});
    request(createServer({publicDestinationsOnly: true}))
      .get('/media.example.com:443/movie.mp4')
      .set('Origin', 'https://app.example.com')
      .set('Range', 'bytes=0-3')
      .expect('Access-Control-Allow-Origin', '*')
      .expect('Content-Range', 'bytes 0-3/128')
      .expect(206, function(err) {
        assert.ifError(err);
        media.done();
        done();
      });
  });

  it('preserves CORS and follows public redirects using media proxy paths', function(done) {
    var upstream = nock('http://images.example.com')
      .get('/a.gif')
      .reply(302, '', {Location: 'https://cdn.example.com/a.gif'});
    var cdn = nock('https://cdn.example.com', {reqheaders: {host: 'cdn.example.com'}})
      .get('/a.gif')
      .reply(200, 'fixture', {'Content-Type': 'image/gif'});

    var server = createServer({
      publicDestinationsOnly: true,
      requireHeader: ['origin'],
      getProxyForUrl: function() {
        throw new Error('Public egress must use a direct connection');
      },
    });
    request(server)
      .get('/images.example.com:80/a.gif')
      .set('Origin', 'https://app.example.com')
      .expect('Access-Control-Allow-Origin', '*')
      .expect('X-Final-Url', 'https://cdn.example.com/a.gif')
      .expect(200, function(err) {
        assert.ifError(err);
        upstream.done();
        cdn.done();
        done();
      });
  });
});
