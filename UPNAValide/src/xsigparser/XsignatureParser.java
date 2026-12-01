package xsigparser;
/**
 *
 * @author MAZ
 */
import javax.xml.crypto.dsig.XMLSignature;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
//
public final class XsignatureParser {

  public String getNID (final Element xsignature) {
    // Find <NID> element in document.
    final NodeList nl = xsignature.getElementsByTagName("NID");
    if (nl.getLength() == 0) {
      throw new IllegalArgumentException("Elemento <NID> no encontrado en fichero de firma");
    }
    return  nl.item(0).getTextContent();
  }

  public String getServerURI (final Element xsignature) {
    // Find <IP-PORT> element in document.
    final NodeList nl = xsignature.getElementsByTagName("URI");
    if (nl.getLength() == 0) {
      throw new IllegalArgumentException("Elemento <URI> no encontrado en fichero de firma");
    }
    return  nl.item(0).getTextContent();
  }

  public String getDigestAlgorithm (final Element xsignature) {
    // Find <DIGEST-ALGORITHM> element in document.
    final NodeList nl = xsignature.getElementsByTagName("DIGEST-ALGORITHM");
    if (nl.getLength() == 0) {
      throw new IllegalArgumentException("Elemento <DIGEST-ALGORITHM> no encontrado en fichero de firma");
    }
    return nl.item(0).getTextContent();
  }

  public String getDigestValue (final Element xsignature) {
    // Find <DIGEST-VALUE> element in document.
    final NodeList nl = xsignature.getElementsByTagName("DIGEST-VALUE");
    if (nl.getLength() == 0) {
      throw new IllegalArgumentException("Elemento <DIGEST-VALUE> no encontrado en fichero de firma");
    }
    return nl.item(0).getTextContent();
  }

  public Node getSignature (final Element xsignature) {
    // Find <Signature> element in document.
    final NodeList nl = xsignature.getElementsByTagNameNS(XMLSignature.XMLNS, "Signature");
    if (nl.getLength() == 0) {
      throw new IllegalArgumentException("Elemento <Signature> no encontrado en fichero de firma");
    }
    return nl.item(0);
  }

}
