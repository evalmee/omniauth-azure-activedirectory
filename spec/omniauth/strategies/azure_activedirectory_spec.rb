#-------------------------------------------------------------------------------
# Copyright (c) 2015 Micorosft Corporation
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
# THE SOFTWARE.
#-------------------------------------------------------------------------------

require 'spec_helper'
require 'omniauth-azure-activedirectory'
require 'rack/mock'

# Discovery and key endpoints are stubbed. ID tokens are signed in the specs
# with a throwaway RSA key, published through a self-signed x5c certificate,
# so that every check can be exercised on a token that passes all the others.
describe OmniAuth::Strategies::AzureActiveDirectory do
  def self.build_signing_key
    key = OpenSSL::PKey::RSA.new(2048)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 1
    cert.subject = cert.issuer = OpenSSL::X509::Name.parse('/CN=omniauth-azure-activedirectory-spec')
    cert.public_key = key.public_key
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 3600
    cert.sign(key, OpenSSL::Digest.new('SHA256'))
    [key, Base64.strict_encode64(cert.to_der)]
  end

  SIGNING_KEY, SIGNING_X5C = build_signing_key
  OTHER_SIGNING_KEY, = build_signing_key

  let(:app) { ->(_env) { [200, {}, ['Hello world.']] } }

  let(:client_id) { 'the client id' }
  let(:tenant) { 'tenant' }
  let(:tenant_guid) { '72f988bf-86f1-41af-91ab-2d7cd011db47' }
  let(:issuer) { "https://sts.windows.net/#{tenant_guid}/" }
  let(:discovery_issuer) { issuer }
  let(:kid) { 'abc123' }
  let(:code) { 'code' }
  let(:nonce) { 'my nonce' }
  let(:session_state) { 'session state' }
  let(:auth_endpoint_host) { 'authorize.com' }

  let(:openid_config) do
    { 'issuer' => discovery_issuer,
      'authorization_endpoint' => "http://#{auth_endpoint_host}",
      'jwks_uri' => 'https://login.windows.net/common/discovery/keys' }
  end
  let(:keys) { [{ 'kid' => kid, 'x5c' => [SIGNING_X5C] }] }

  before(:each) do
    stub_request(:get, "https://login.windows.net/#{tenant}/.well-known/openid-configuration")
      .to_return(status: 200, body: JSON.generate(openid_config))
    stub_request(:get, 'https://login.windows.net/common/discovery/keys')
      .to_return(status: 200, body: JSON.generate('keys' => keys))
  end

  def c_hash_for(value)
    digest = OpenSSL::Digest.new('sha256').digest(value)
    JWT::Base64.url_encode(digest[0, digest.length / 2])
  end

  def header_values(headers, name)
    key = headers.keys.find { |k| k.to_s.casecmp(name).zero? }
    return [] unless key
    Array(headers[key]).flat_map { |value| value.to_s.split("\n") }
  end

  let(:now) { Time.now.to_i }
  let(:claims) do
    { 'iss' => issuer,
      'aud' => client_id,
      'sub' => 'the subject',
      'tid' => tenant_guid,
      'iat' => now - 10,
      'nbf' => now - 10,
      'exp' => now + 3600,
      'nonce' => nonce,
      'c_hash' => c_hash_for(code),
      'name' => 'John Smith',
      'email' => 'jsmith@contoso.com',
      'given_name' => 'John',
      'family_name' => 'Smith' }
  end
  let(:signing_key) { SIGNING_KEY }
  let(:token_kid) { kid }
  let(:id_token) { JWT.encode(claims, signing_key, 'RS256', kid: token_kid) }

  describe 'callback' do
    let(:callback_params) do
      { 'id_token' => id_token, 'session_state' => session_state, 'code' => code }
    end
    let(:session) { { 'omniauth-azure-activedirectory.nonce' => nonce } }
    let(:cookie_header) { nil }
    let(:env) do
      Rack::MockRequest.env_for(
        'https://example.org/auth/azureactivedirectory/callback',
        method: 'POST', params: callback_params
      ).tap do |e|
        e['rack.session'] = session
        e['HTTP_COOKIE'] = cookie_header if cookie_header
      end
    end
    let(:strategy) { described_class.new(app, client_id, tenant) }
    let(:response) { strategy.call!(env) }
    let(:auth_hash) { response && env['omniauth.auth'] }

    shared_examples 'a rejected token' do |message|
      it "responds 400 with #{message.inspect}" do
        expect(response[0]).to eq 400
        expect(response[2].join).to include(message)
      end

      it 'does not authenticate' do
        response
        expect(env['omniauth.auth']).to be_nil
      end
    end

    context 'with a valid token' do
      it 'calls the app' do
        expect(response[0]).to eq 200
      end

      it 'builds the auth hash' do
        expect(auth_hash.uid).to eq 'the subject'
        expect(auth_hash.info['name']).to eq 'John Smith'
        expect(auth_hash.info['first_name']).to eq 'John'
        expect(auth_hash.info['last_name']).to eq 'Smith'
        expect(auth_hash.info['email']).to eq 'jsmith@contoso.com'
        expect(auth_hash.credentials['code']).to eq code
        expect(auth_hash.extra['session_state']).to eq session_state
      end

      it 'consumes the session nonce' do
        response
        expect(session).not_to have_key('omniauth-azure-activedirectory.nonce')
      end
    end

    context 'with an issuer from another tenant' do
      let(:claims) { super().merge('iss' => 'https://sts.windows.net/00000000-0000-0000-0000-000000000000/') }
      it_behaves_like 'a rejected token', 'Invalid issuer'
    end

    context 'with an audience for another application' do
      let(:claims) { super().merge('aud' => 'another client id') }
      it_behaves_like 'a rejected token', 'Invalid audience'
    end

    context 'when the discovery document has no issuer' do
      let(:openid_config) { super().merge('issuer' => nil) }
      it 'refuses to build the verification options' do
        strategy.call!(Rack::MockRequest.env_for('https://example.org/elsewhere').merge('rack.session' => {}))
        expect { strategy.send(:verify_options) }
          .to raise_error(StandardError, 'No issuer in OpenId config response.')
      end
    end

    context 'with a multi-tenant issuer template' do
      let(:discovery_issuer) { 'https://sts.windows.net/{tenantid}/' }

      context 'and a token issued by its own tenant' do
        it 'authenticates' do
          expect(response[0]).to eq 200
          expect(auth_hash.uid).to eq 'the subject'
        end
      end

      context 'and an issuer that does not match the tid claim' do
        let(:claims) { super().merge('tid' => '11111111-1111-1111-1111-111111111111') }
        it_behaves_like 'a rejected token', 'Invalid issuer'
      end

      context 'and an issuer from another authority' do
        let(:claims) { super().merge('iss' => "https://sts.imposter.net/#{tenant_guid}/") }
        it_behaves_like 'a rejected token', 'Invalid issuer'
      end
    end

    %w(sub exp iat nbf).each do |claim|
      context "with no #{claim} claim" do
        let(:claims) { super().tap { |c| c.delete(claim) } }
        it_behaves_like 'a rejected token', "Missing required claim #{claim}"
      end
    end

    context 'with an expired token' do
      let(:claims) { super().merge('exp' => now - 10) }
      it_behaves_like 'a rejected token', 'Signature has expired'
    end

    context 'with a token signed by another key' do
      let(:signing_key) { OTHER_SIGNING_KEY }
      it_behaves_like 'a rejected token', 'Signature verification failed'
    end

    context 'with a non-matching kid' do
      let(:token_kid) { 'unknown kid' }
      it_behaves_like 'a rejected token', 'No keys from key endpoint match the id token'
    end

    context 'with a non-matching c_hash' do
      let(:claims) { super().merge('c_hash' => c_hash_for('another code')) }
      it_behaves_like 'a rejected token', 'c_hash in id token does not match auth code.'
    end

    context 'with a non-matching nonce' do
      let(:claims) { super().merge('nonce' => 'not my nonce') }
      it_behaves_like 'a rejected token', 'Returned nonce did not match.'
    end

    context 'with neither a nonce in the token nor one issued to the browser' do
      let(:claims) { super().tap { |c| c.delete('nonce') } }
      let(:session) { {} }
      it_behaves_like 'a rejected token', 'Returned nonce did not match.'
    end

    context 'when the session lost the nonce but the nonce cookie came back' do
      let(:session) { {} }
      let(:cookie_header) { "omniauth_azure_activedirectory_nonce=#{nonce}" }

      it 'authenticates' do
        expect(response[0]).to eq 200
        expect(auth_hash.uid).to eq 'the subject'
      end

      it 'expires the nonce cookie' do
        cookies = header_values(response[1], 'set-cookie')
        expect(cookies).to include(a_string_starting_with('omniauth_azure_activedirectory_nonce=; path=/; max-age=0'))
      end
    end

    context 'when a nonce cookie carries another nonce' do
      let(:session) { {} }
      let(:cookie_header) { 'omniauth_azure_activedirectory_nonce=not my nonce' }
      it_behaves_like 'a rejected token', 'Returned nonce did not match.'

      it 'expires the nonce cookie on the rejection too' do
        cookies = header_values(response[1], 'set-cookie')
        expect(cookies).to include(a_string_starting_with('omniauth_azure_activedirectory_nonce=;'))
      end
    end

    context 'without an id_token' do
      let(:callback_params) { { 'code' => code } }
      it_behaves_like 'a rejected token', 'no id_token given'
    end
  end

  describe '#request_phase' do
    let(:url) { 'https://example.org/somewhere' }
    let(:env) { Rack::MockRequest.env_for(url).tap { |e| e['rack.session'] = {} } }
    let(:strategy) { described_class.new(app, client_id, tenant) }
    subject(:response) { strategy.request_phase }
    before(:each) { strategy.call!(env) }

    let(:location) { URI(header_values(response[1], 'location').first) }
    let(:issued_nonce) { Hash[URI.decode_www_form(location.query)]['nonce'] }

    it 'redirects to the authorize endpoint' do
      expect(response.first).to eq 302
      expect(location.host).to eq auth_endpoint_host
    end

    it 'stores the issued nonce in the session' do
      expect(issued_nonce).not_to be_empty
      expect(env['rack.session']['omniauth-azure-activedirectory.nonce']).to eq issued_nonce
    end

    context 'over HTTPS' do
      it 'also stores the issued nonce in a cross-site cookie' do
        expect(header_values(response[1], 'set-cookie')).to eq [
          "omniauth_azure_activedirectory_nonce=#{issued_nonce}; path=/; max-age=3600; secure; httponly; samesite=none"
        ]
      end
    end

    context 'over plain HTTP' do
      let(:url) { 'http://example.org/somewhere' }

      it 'sets no nonce cookie, since browsers drop SameSite=None without Secure' do
        expect(header_values(response[1], 'set-cookie')).to be_empty
      end
    end
  end

  describe '#read_nonce' do
    let(:strategy) { described_class.new(app, client_id, tenant) }
    let(:env) { { 'rack.session' => {} } }
    before(:each) { strategy.call!(env) }
    subject { strategy.send(:read_nonce) }

    context 'before a nonce is set' do
      it { is_expected.to be nil }
    end

    context 'after a nonce is set' do
      before(:each) { @nonce = strategy.send(:new_nonce) }
      it 'should match' do
        expect(subject).to eq @nonce
      end
    end

    context 'twice in a row' do
      before(:each) do
        strategy.send(:new_nonce)
        strategy.send(:read_nonce)
      end
      it { is_expected.to be nil }
    end
  end
end
