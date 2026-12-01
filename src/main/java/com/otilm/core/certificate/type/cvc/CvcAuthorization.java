package com.otilm.core.certificate.type.cvc;

/**
 * What a certificate holder may do, from its certificate holder authorization template.
 *
 * @param terminalType the object identifier of the terminal type
 * @param role cvca, dv-domestic, dv-foreign or terminal
 * @param accessRights the relative authorization in hexadecimal, without the two bits that carry the role
 */
public record CvcAuthorization(String terminalType, String role, String accessRights) {
}
