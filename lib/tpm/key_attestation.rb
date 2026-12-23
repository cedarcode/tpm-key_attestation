# frozen_string_literal: true

require "openssl"
require "tpm/key_attestation/version"

require "tpm/aik_certificate"
require "tpm/certify_validator"
require "tpm/constants"
require "tpm/public_area"

module TPM
  class KeyAttestation
    # https://docs.microsoft.com/en-us/windows-server/security/guarded-fabric-shielded-vm/guarded-fabric-install-trusted-tpm-root-certificates
    TRUSTED_CERTIFICATES =
      begin
        pattern = File.expand_path(File.join(__dir__, "certificates", "*", "RootCA", "*.*"))
        Dir.glob(pattern).map do |filename|
          file = File.binread(filename)
          OpenSSL::X509::Certificate.new(file)
        end
      end

    OID_TCG_KP_AIK_CERTIFICATE = "2.23.133.8.3"
    OID_ANY_EXTENDED_KEY_USAGE = "2.5.29.37.0"

    class Error < StandardError; end

    attr_reader(
      :certify_info,
      :signature,
      :certified_key,
      :certificates,
      :signature_algorithm,
      :hash_algorithm,
      :qualifying_data,
      :trusted_certificates
    )

    def initialize(
      certify_info,
      signature,
      certified_key,
      certificates,
      qualifying_data,
      signature_algorithm: ALG_RSASSA,
      hash_algorithm: ALG_SHA256,
      trusted_certificates: TRUSTED_CERTIFICATES
    )
      @certify_info = certify_info
      @signature = signature

      @certified_key = certified_key
      @certificates = certificates
      @signature_algorithm = signature_algorithm
      @hash_algorithm = hash_algorithm
      @qualifying_data = qualifying_data
      @trusted_certificates = trusted_certificates
    end

    def key
      if valid?
        public_area.key
      end
    end

    def valid?
      certify_validator.valid?(aik_certificate.public_key) &&
        aik_certificate.conformant? &&
        trustworthy?
    end

    private

    def certify_validator
      @certify_validator ||=
        TPM::CertifyValidator.new(
          certify_info,
          signature,
          qualifying_data,
          public_area,
          signature_algorithm: signature_algorithm,
          hash_algorithm: hash_algorithm
        )
    end

    def trustworthy?
      x509_certificates = certificates.map { |c| OpenSSL::X509::Certificate.new(c) }

      trust_store.verify(x509_certificates[0], x509_certificates[1..-1]) &&
        intermediate_certificates(trust_store.chain).all? { |certificate| allowed_to_issue_aik?(certificate) }
    end

    # The verified chain goes from the AIK certificate to the trust anchor, both excluded here
    def intermediate_certificates(verified_chain)
      verified_chain[1..-2]
    end

    # An extended key usage in a CA certificate limits what the CA can issue certificates for.
    # Store#verify doesn't enforce it here, as OpenSSL has no built-in purpose for AIK certificates.
    def allowed_to_issue_aik?(ca_certificate)
      extension = ca_certificate.extensions.detect { |ext| ext.oid == "extendedKeyUsage" }
      return true unless extension

      oids = extended_key_usage_oids(extension)
      oids.include?(OID_TCG_KP_AIK_CERTIFICATE) || oids.include?(OID_ANY_EXTENDED_KEY_USAGE)
    end

    def extended_key_usage_oids(extension)
      # TODO: use Extension#value_der once we drop support for openssl gem < 2.2
      extension_value = OpenSSL::ASN1.decode(extension.to_der).value.last.value

      OpenSSL::ASN1.decode(extension_value).value.map(&:oid)
    end

    def trust_store
      @trust_store ||=
        OpenSSL::X509::Store.new.tap do |trust_store|
          trusted_certificates.uniq(&:serial).each { |trusted_certificate| trust_store.add_cert(trusted_certificate) }
        end
    end

    def aik_certificate
      @aik_certificate ||= TPM::AIKCertificate.from_der(certificates.first)
    end

    def public_area
      @public_area ||= TPM::PublicArea.new(certified_key)
    end
  end
end
