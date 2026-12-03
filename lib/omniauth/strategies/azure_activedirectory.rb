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

require 'jwt'
require 'net/http'
require 'omniauth'
require 'openssl'
require 'securerandom'

module OmniAuth
  module Strategies
    # A strategy for authentication against Azure Active Directory.
    class AzureActiveDirectory
      include OmniAuth::AzureActiveDirectory
      include OmniAuth::Strategy

      ##
      # The client id (key) and tenant must be configured when the OmniAuth
      # middleware is installed. Example:
      #
      #    require 'omniauth'
      #    require 'omniauth-azure-activedirectory'
      #
      #    use OmniAuth::Builder do
      #      provider :azure_activedirectory, ENV['AAD_KEY'], ENV['AAD_TENANT']
      #    end
      #
      args [:client_id, :tenant]
      option :client_id, nil
      option :tenant, nil

      # instead of hard coding client_id and tenant, you may pass a class that
      # determines these values at runtime to support multiple tenants
      option :tenant_provider, nil

      # points to the openid discovery json document. may also be set by the
      # tenant provider (just implement an openid_config_url method)
      #
      # Defaults to
      # "https://login.windows.net/#{tenant}/.well-known/openid-configuration"
      option :openid_config_url

      # URL parameter(s) to be used with the authorize_endpoint_url for triggering
      # display of the password reset page.may also be set by the
      # tenant provider (just implement the reset_password_param method)
      # This has to be a valid query string, i.e. "p=B2C_1_sipr"
      option :reset_password_param

      # Field renaming is an attempt to fit the OmniAuth recommended schema as
      # best as possible.
      #
      # @see https://github.com/intridea/omniauth/wiki/Auth-Hash-Schema
      uid { @claims['sub'] }
      info do
        { name: @claims['name'],
          email: @claims['email'] || @claims['upn'] || @claims['preferred_username'],
          first_name: @claims['given_name'],
          last_name: @claims['family_name'] }
      end
      credentials { { code: @code } }
      extra do
        { session_state: @session_state,
          raw_info: {
            id_token: @id_token,
            id_token_claims: @claims,
            id_token_header: @header
          },
          tenant_info: tenant_info_for_claims
        }
      end

      DEFAULT_RESPONSE_TYPE = 'code id_token'
      DEFAULT_RESPONSE_MODE = 'form_post'

      # Claims that every Azure AD ID token carries. A token missing one of
      # them is rejected instead of skipping the matching check.
      REQUIRED_CLAIMS = %w(iss aud sub exp iat nbf).freeze

      # Multi-tenant discovery documents (tenant "common" or "organizations")
      # publish an issuer template containing this placeholder.
      TENANT_ID_PLACEHOLDER = '{tenantid}'.freeze

      NONCE_SESSION_KEY = 'omniauth-azure-activedirectory.nonce'.freeze

      # The nonce is also kept in a dedicated cookie: the default form_post
      # response is a cross-site POST, on which browsers do not send a
      # SameSite=Lax session cookie (the Rails default since 6.1).
      NONCE_COOKIE = 'omniauth_azure_activedirectory_nonce'.freeze
      NONCE_COOKIE_MAX_AGE = 3600

      ##
      # Overridden method from OmniAuth::Strategy. This is called before
      # request_phase or callback_phase are called.
      def setup_phase
        if options.tenant_provider
          @tenant_provider = options.tenant_provider.new(self)
          options.client_id = @tenant_provider.client_id
          options.tenant = @tenant_provider.tenant_id
          if @tenant_provider.respond_to?(:openid_config_url)
            options.openid_config_url = @tenant_provider.openid_config_url
          end
          if @tenant_provider.respond_to?(:reset_password_param)
            options.reset_password_param = @tenant_provider.reset_password_param
          end
        end

        super
      end

      ##
      # Overridden method from OmniAuth::Strategy. This is the first step in the
      # authentication process.
      def request_phase
        if options.client_id.nil? || options.tenant.nil?
          [ 400, {}, ["Invalid Tenant"] ]
        else
          with_nonce_cookie(redirect(authorize_endpoint_url))
        end
      end

      ##
      # Overridden method from OmniAuth::Strategy. This is the second step in
      # the authentication process. It is called after the user enters
      # credentials at the authorization endpoint.
      def callback_phase
        with_nonce_cookie(validate_callback || super)
      end

      private

      ##
      # Validates the callback parameters and the ID token. Returns the
      # response to send when the callback is rejected, or nil once @claims
      # is set and the callback can proceed.
      #
      # @return Array, nil
      def validate_callback
        # invalid config would lead to failure in validate_and_parse_id_token
        # later anyway, so catch that here and fail in a defined manner
        if options.client_id.nil? || options.tenant.nil?
          return [ 400, {}, ["Invalid Tenant"] ]
        end

        if error = request.params['error_reason'] || request.params['error']

          if error == 'access_denied' and
            desc = request.params['error_description'] and
            desc =~ /^AADB2C90118:/

            return redirect reset_password_endpoint_url

          else
            return fail!(error) # invokes the configured on_failure handler and return its response
          end

        end

        @session_state = request.params['session_state']

        @id_token = request.params['id_token']
        unless @id_token && !@id_token.empty?
          return [400, {}, ["no id_token given"]]
        end

        @code = request.params['code']
        @claims, @header = validate_and_parse_id_token(@id_token)
        validate_chash(@code, @claims, @header)
        nil
      rescue JWT::VerificationError, JWT::DecodeError
        return [ 400, {}, ["Invalid ID token: #{$!}"] ]
      end

      ##
      # Constructs a one-time-use authorize_endpoint. This method will use
      # a new nonce on each invocation.
      #
      # @return String
      def authorize_endpoint_url
        uri = URI(openid_config['authorization_endpoint'])
        @issued_nonce = new_nonce
        params = {
          client_id: client_id,
          scope: "openid profile",
          redirect_uri: redirect_uri,
          response_mode: response_mode,
          response_type: response_type,
          nonce: @issued_nonce
        }.to_a
        # preserve existing URL params
        if uri.query
          params += URI.decode_www_form(String(uri.query))
        end
        uri.query = URI.encode_www_form(params)
        uri.to_s
      end

      ##
      # URL of the Azure password reset page
      #
      def reset_password_endpoint_url
        if query_string = options["reset_password_param"]
          uri = URI(authorize_endpoint_url)
          reset_password_param = Hash[URI.decode_www_form(query_string)]
          params = Hash[URI.decode_www_form(String(uri.query))]
          params.update reset_password_param
          uri.query = URI.encode_www_form params.to_a
          uri.to_s
        else
          authorize_endpoint_url
        end
      end

      def redirect_uri
        options[:redirect_uri] || callback_url
      end

      ##
      # The client id of the calling application. This must be configured where
      # AzureAD is installed as an OmniAuth strategy.
      #
      # @return String
      def client_id
        return options.client_id if options.client_id
        fail StandardError, 'No client_id specified in AzureAD configuration.'
      end

      ##
      # The expected id token issuer taken from the discovery endpoint.
      #
      # @return String
      def issuer
        iss = openid_config['issuer']
        return iss if iss.is_a?(String) && !iss.empty?
        fail StandardError, 'No issuer in OpenId config response.'
      end

      ##
      # Whether the discovery issuer is a multi-tenant template, as published
      # for the "common" and "organizations" tenants.
      #
      # @return Boolean
      def multi_tenant_issuer?
        issuer.include?(TENANT_ID_PLACEHOLDER)
      end

      ##
      # The issuer value handed to the JWT library. A multi-tenant template
      # becomes a pattern accepting any tenant id; #validate_issuer_tenant
      # then checks that the tenant in `iss` is the token's own `tid`.
      #
      # @return String, Regexp
      def expected_issuer
        return issuer unless multi_tenant_issuer?
        prefix, suffix = issuer.split(TENANT_ID_PLACEHOLDER, 2)
        /\A#{Regexp.escape(prefix)}[0-9a-fA-F-]{36}#{Regexp.escape(suffix)}\z/
      end

      ##
      # For a multi-tenant issuer template, the token's issuer must be the
      # template filled with the token's own tenant id.
      #
      # @param Hash claims
      def validate_issuer_tenant(claims)
        return unless multi_tenant_issuer?
        expected = issuer.sub(TENANT_ID_PLACEHOLDER, claims['tid'].to_s)
        return if claims['iss'] == expected
        fail JWT::InvalidIssuerError,
             "Invalid issuer. Expected #{expected}, received #{claims['iss']}"
      end

      ##
      # Fetches the current signing keys for Azure AD. Note that there should
      # always two available, and that they have a 6 week rollover.
      #
      # Each key is a hash with the following fields:
      #   kty, use, kid, x5t, n, e, x5c
      #
      # @return Array[Hash]
      def fetch_signing_keys
        uri = URI(signing_keys_url)
        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = true if uri.scheme == 'https'
        request = Net::HTTP::Get.new(uri.request_uri)
        response = http.request(request)
        parsed_response = JSON.parse(response.body)
        parsed_response['keys']
      rescue JSON::ParserError
        raise StandardError, 'Unable to fetch AzureAD signing keys.'
      end

      ##
      # Fetches the OpenId Connect configuration for the AzureAD tenant. This
      # contains several import values, including:
      #
      #   authorization_endpoint
      #   token_endpoint
      #   token_endpoint_auth_methods_supported
      #   jwks_uri
      #   response_types_supported
      #   response_modes_supported
      #   subject_types_supported
      #   id_token_signing_alg_values_supported
      #   scopes_supported
      #   issuer
      #   claims_supported
      #   microsoft_multi_refresh_token
      #   check_session_iframe
      #   end_session_endpoint
      #   userinfo_endpoint
      #
      # @return Hash
      def fetch_openid_config
        uri = URI(openid_config_url)
        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = true if uri.scheme == 'https'
        request = Net::HTTP::Get.new(uri.request_uri)
        response = http.request(request)
        JSON.parse(response.body)
      rescue JSON::ParserError
        raise StandardError, 'Unable to fetch OpenId configuration for ' \
                             'AzureAD tenant.'
      end

      ##
      # Generates a new nonce for one time use. Stores it in the session so
      # multiple users don't share nonces. All nonces should be generated by
      # this method. Over HTTPS, #with_nonce_cookie also stores it in a
      # dedicated cookie.
      #
      # @return String
      def new_nonce
        session[NONCE_SESSION_KEY] = SecureRandom.uuid
      end

      ##
      # A memoized version of #fetch_openid_config.
      #
      # @return Hash
      def openid_config
        @openid_config ||= fetch_openid_config
      end

      ##
      # The location of the OpenID configuration for the tenant.
      #
      # @return String
      def openid_config_url
        options[:openid_config_url] ||
          "https://login.windows.net/#{tenant}/.well-known/openid-configuration"
      end

      ##
      # Returns the most recent nonce for the session and deletes it from the
      # session.
      #
      # @return String
      def read_nonce
        session.delete(NONCE_SESSION_KEY)
      end

      ##
      # The nonce stored in the dedicated cookie, if the browser sent it. The
      # cookie is expired by #with_nonce_cookie on the callback response.
      #
      # @return String, nil
      def read_nonce_cookie
        request.cookies[NONCE_COOKIE]
      end

      ##
      # Whether the token's nonce matches a nonce issued to this browser.
      # Both stores are always consumed. A token or a browser without a nonce
      # never matches.
      #
      # @param String claimed_nonce
      # @return Boolean
      def nonce_matches?(claimed_nonce)
        expected_nonces = [read_nonce, read_nonce_cookie]
        return false unless claimed_nonce.is_a?(String) && !claimed_nonce.empty?
        expected_nonces.any? do |expected|
          expected.is_a?(String) && !expected.empty? &&
            Rack::Utils.secure_compare(expected, claimed_nonce)
        end
      end

      ##
      # Adds the nonce cookie to a phase's response: it is set when this phase
      # issued a nonce over HTTPS, and expired when the browser sent one back
      # and no new nonce was issued.
      #
      # @param Array response a Rack response triple
      # @return Array
      def with_nonce_cookie(response)
        cookie =
          if @issued_nonce
            nonce_cookie(@issued_nonce, NONCE_COOKIE_MAX_AGE) if request.ssl?
          elsif request.cookies.key?(NONCE_COOKIE)
            nonce_cookie('', 0)
          end
        return response unless cookie && response.is_a?(Array)

        status, headers, body = response
        headers = headers.dup if headers.frozen?
        append_set_cookie_header(headers, cookie)
        [status, headers, body]
      end

      ##
      # SameSite=None lets the cookie travel with Azure's cross-site
      # form_post; browsers require Secure alongside it.
      #
      # @return String
      def nonce_cookie(value, max_age)
        cookie = "#{NONCE_COOKIE}=#{value}; path=/; max-age=#{max_age}"
        cookie += '; expires=Thu, 01 Jan 1970 00:00:00 GMT' if max_age.zero?
        cookie + '; secure; httponly; samesite=none'
      end

      ##
      # Appends a Set-Cookie value without dropping the ones already set,
      # following the header conventions of Rack 2 (newline-separated
      # string) and Rack 3 (lowercase key, array of values).
      def append_set_cookie_header(headers, cookie)
        rack3 = Gem::Version.new(Rack.release) >= Gem::Version.new('3')
        key = headers.keys.find { |k| k.to_s.casecmp('set-cookie').zero? } ||
              (rack3 ? 'set-cookie' : 'Set-Cookie')
        existing = headers[key]
        headers[key] =
          if existing.nil? || existing.empty?
            cookie
          elsif existing.is_a?(Array)
            existing + [cookie]
          elsif rack3
            [existing, cookie]
          else
            "#{existing}\n#{cookie}"
          end
      end

      ##
      # The response_type that will be set in the authorization request query
      # parameters. Can be overridden by the client, but it shouldn't need to
      # be.
      #
      # @return String
      def response_type
        options[:response_type] || DEFAULT_RESPONSE_TYPE
      end

      ##
      # The response_mode that will be set in the authorization request query
      # parameters. Can be overridden by the client, but it shouldn't need to
      # be.
      #
      # @return String
      def response_mode
        options[:response_mode] || DEFAULT_RESPONSE_MODE
      end

      ##
      # The keys used to sign the id token JWTs. This is just a memoized version
      # of #fetch_signing_keys.
      #
      # @return Array[Hash]
      def signing_keys
        @signing_keys ||= fetch_signing_keys
      end

      ##
      # The location of the public keys of the token signer. This is parsed from
      # the OpenId config response.
      #
      # @return String
      def signing_keys_url
        return openid_config['jwks_uri'] if openid_config.include? 'jwks_uri'
        fail StandardError, 'No jwks_uri in OpenId config response.'
      end

      ##
      # The tenant of the calling application. Note that this must be
      # explicitly configured when installing the AzureAD OmniAuth strategy.
      #
      # @return String
      def tenant
        return options.tenant if options.tenant
        fail StandardError, 'No tenant specified in AzureAD configuration.'
      end

      ##
      # Verifies the signature of the id token as well as the exp, nbf, iat,
      # iss, and aud fields.
      #
      # See OpenId Connect Core 3.1.3.7 and 3.2.2.11.
      #
      # @return Claims, Header
      def validate_and_parse_id_token(id_token)
        # The second parameter is the public key to verify the signature.
        # However, that key is overridden by the value of the executed block
        # if one is present.
        #
        # If you're thinking that this looks ugly with the raw nil and boolean,
        # see https://github.com/jwt/ruby-jwt/issues/59.
        jwt_claims, jwt_header =
          JWT.decode(id_token, nil, true, verify_options) do |header|
            # There should always be one key from the discovery endpoint that
            # matches the id in the JWT header.
            unless key = signing_keys.find{|k|
              k['kid'] == header['kid']
            }
              fail JWT::VerificationError, 'No keys from key endpoint match the id token'
            end

            # The key also contains other fields, such as n and e, that are
            # redundant. x5c is sufficient to verify the id token.
            if x5c = key['x5c'] and !x5c.empty?
              OpenSSL::X509::Certificate.new(JWT::Base64.url_decode(x5c.first)).public_key
            # no x5c, so we resort to e and n
            elsif exp = key['e'] and mod = key['n']
              key = OpenSSL::PKey::RSA.new
              mod = openssl_bn_for mod
              exp = openssl_bn_for exp
              if key.respond_to? :set_key
                # Ruby 2.4 ff
                key.set_key mod, exp, nil
              else
                # Ruby < 2.4
                key.e = exp
                key.n = mod
              end
              key.public_key
            else
              fail JWT::VerificationError, 'Key has no info for verification'
            end
          end
        validate_issuer_tenant(jwt_claims)
        return jwt_claims, jwt_header if nonce_matches?(jwt_claims['nonce'])
        fail JWT::DecodeError, 'Returned nonce did not match.'
      end

      def openssl_bn_for(s)
        s.strip!
        # Pad the string so its length is divisible by 4
        # this is necessary only with Ruby < 2.3, from then on
        # Base64.urlsafe_decode64 is clever enough to add the padding itself
        if !s.end_with?("=") && s.length % 4 != 0
          s = s.ljust((s.length + 3) & ~3, "=")
        end
        bytes = Base64.urlsafe_decode64 s
        OpenSSL::BN.new bytes, 2
      end

      ##
      # Verifies that the c_hash the id token claims matches the authorization
      # code. See OpenId Connect Core 3.3.2.11.
      #
      # @param String code
      # @param Hash claims
      # @param Hash header
      def validate_chash(code, claims, header)
        # This maps RS256 -> sha256, ES384 -> sha384, etc.
        algorithm = (header['alg'] || 'RS256').sub(/RS|ES|HS/, 'sha')
        full_hash = OpenSSL::Digest.new(algorithm).digest code
        c_hash = JWT::Base64.url_encode full_hash[0..full_hash.length / 2 - 1]
        return if c_hash == claims['c_hash']
        fail JWT::VerificationError,
             'c_hash in id token does not match auth code.'
      end

      ##
      # The options passed to the Ruby JWT library to verify the id token.
      # Note that these are not all the checks we perform. Some (like nonce)
      # are not handled by the JWT API and are checked manually in
      # #validate_and_parse_id_token.
      #
      # The JWT library only reads symbol keys: with string keys, the issuer
      # and audience checks are silently skipped.
      #
      # @return Hash
      def verify_options
        { verify_expiration: true,
          algorithms: %w(RS256),
          verify_not_before: true,
          verify_iat: true,
          verify_iss: true,
          iss: expected_issuer,
          verify_aud: true,
          aud: client_id,
          required_claims: REQUIRED_CLAIMS }
      end

      ##
      # Returns tenant info from the tenant provider if available and configured.
      #
      # @return Hash, nil
      def tenant_info_for_claims
        return nil unless defined?(@tenant_provider) && @tenant_provider
        return nil unless @tenant_provider.respond_to?(:info)
        @tenant_provider.info(@claims)
      end
    end
  end
end

OmniAuth.config.add_camelization 'azure_activedirectory', 'AzureActiveDirectory'
