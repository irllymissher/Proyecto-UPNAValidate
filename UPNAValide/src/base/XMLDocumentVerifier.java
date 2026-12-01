package base;
/**
 * @author MAZ
 * 
 * Esta clase no debe ser modificada
 * 
 * Proporciona el código completo para verificar una firma XML versión 1.1.
 * El nombre del documento XML con la firma se especifica com otercer argumento.
 * El alias de la clave pública con la que verificar la firma se especifica
 * como segundo argumento.
 * Como primer argumento hay que proporcionar el nombre del keystore
 * que contiene la clave pública.
 * Con vistas a simplificar el código y para facilitar el empleo de la clase por
 * parte del usuario/a, la contraseña de acceso al keystore se proporciona como
 * cuarto argumento.
 * 
 */
import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.cert.CertificateException;
import javax.xml.XMLConstants;
import javax.xml.crypto.MarshalException;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureException;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.transform.dom.DOMSource;
import javax.xml.validation.Schema;
import javax.xml.validation.SchemaFactory;
import javax.xml.validation.Validator;
import org.w3c.dom.Document;
import org.w3c.dom.Node;
import org.w3c.dom.Element;
import org.xml.sax.SAXException;
import org.xml.sax.helpers.DefaultHandler;
import xsigparser.XsignatureParser;
//
public final class XMLDocumentVerifier {
  
  public static void main (final String[] args) {

    if (args.length != 4) {
      System.err.println("Usage: file-to-verify alias keystore-name password");
      return;
    }
    
    //
    final String sigFilename = args[0];    
    final String alias = args[1];
    final String keystoreName = args[2];
    final char[] password = args[3].toCharArray();
    //    
    
    // Proporciona la ubicación del sistema de ficheros desde la que se ejecuta
    // la aplicación; evita tener que emplear System.getProperty("user.dir").
    final FileSystem fileSystem = FileSystems.getDefault();

    // Load keystore in RAM
    final KeyStore ks;
    try {

      final Path pathToKeystore = fileSystem.getPath("keystores", "base", keystoreName);
      final File keystoreFile = pathToKeystore.toFile();     

      // Get user password and load keystore
      ks = KeyStore.getInstance(keystoreFile, password);
    } catch (final IOException ex) {
      System.err.println("Problema de I/O con el keystore (contraseña puede ser incorrecta)");
      System.out.println(ex.getCause());
      return;
    } catch (final NoSuchAlgorithmException ex) {
      System.err.println("Problema en keystore (verificación de integridad no posible en plataforma)");
      System.out.println(ex.getCause());
      return;
    } catch (final CertificateException ex) {
      System.err.println("Problema de carga de certificado");
      System.out.println(ex.getCause());
      return;
    } catch (final KeyStoreException ex) {
      System.err.println("Problema en keystore (formato de almacenamiento no disponible en plataforma)");
      System.out.println(ex.getCause());
      return;
    }

    /* Get public key from keystore */
    final PublicKey publicKey;   
    try {

      publicKey  = ks.getCertificate(alias).getPublicKey();

    } catch (final KeyStoreException ex) {
      System.err.println("Problema en keystore (keystore no cargado en memoria)");
      System.out.println(ex.getCause());      
      return;
    }
    
    // Create a Validator instance, which can be used
    // to validate an detached signature XML document.
    
    final Schema xsigSchema;
    try {
      // Prepara el esquema que servirá para validar la estructura
      // de los documentos XML que incluyen la firma separada.
      final String xsdFilename = "xsig.upna.xsd";
      final Path pathToXsigSchema = fileSystem.getPath("etc", xsdFilename);
      // Create a SchemaFactory capable of understanding WXS schemas.
      final SchemaFactory factory =
              SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
      // Load a WXS schema, represented by a Schema instance.      
      xsigSchema = factory.newSchema(pathToXsigSchema.toFile());
      
    } catch (final SAXException ex) {
      System.err.println("Esquema de validación mal definido");
      return;
    }

    // Instantiate the document to be validated.
    final Document document;
    try {
        
      final Path pathToSignedDocument =
              fileSystem.getPath("data", "signed.documents", sigFilename);
      final File signatureFile = pathToSignedDocument.toFile();          

      final DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
      dbf.setNamespaceAware(true);
//      dbf.setIgnoringElementContentWhitespace(true);
//      dbf.setExpandEntityReferences(false);      
      
      final DocumentBuilder db = dbf.newDocumentBuilder();
      db.setErrorHandler(new DefaultHandler());
      document = db.parse(signatureFile);

    } catch (final ParserConfigurationException ex) {
      System.err.println("Problema en la configuración del parser");
      return;
    } catch (final SAXException ex) {
      System.err.println("Problema en la intepretación del fichero de firma");
      return;
    } catch (final FileNotFoundException ex) {
      System.err.println("Fichero de firma no encontrado");
      return;
    } catch (final IOException ex) {
      System.err.println("Problema de I/O en el fichero de firma");
      return;
    }

    // Validación de estructura del documento de firma XML
    try {
      
      final Validator xsigValidator = xsigSchema.newValidator();  
      xsigValidator.validate(new DOMSource(document));
      
    } catch (final SAXException ex) {
      System.err.println("Documento XML con la firma NO cumple con esquema");
      System.err.println(ex);
      return; 
    } catch (final IOException ex) {
      System.err.println("Problema de lectura con el documento de firma");
      return;
    }
    
    // <XSIGNATURE> root element
    final Element xsignature = document.getDocumentElement();
    
    // Find <Signature> element in <XSIGNATURE> elements.
    final XsignatureParser xsigParser = new XsignatureParser();
    final Node signatureElement = xsigParser.getSignature(xsignature);

    // Recover the validation context.
    final DOMValidateContext valContext =
            new DOMValidateContext(publicKey, signatureElement);
     
    // Unmarshal the XMLSignature.
    final XMLSignature signature;
    try {
      // Create a DOM XMLSignatureFactory that will be used
      // to unmarshal the document containing the XMLSignature      
      final XMLSignatureFactory xmlSignatureFactory = XMLSignatureFactory.getInstance("DOM");
      signature = xmlSignatureFactory.unmarshalXMLSignature(valContext);
    } catch (final MarshalException ex) {
      System.err.println("Problema al extraer la firma del documento");
      return;
    }  

    // Validate the generated XMLSignature
    try {
      final boolean coreValidity = signature.validate(valContext);
      //
      final File signatureFile =
              fileSystem.getPath("data", "signed.documents", sigFilename).toFile();
      final String signatureFileName = signatureFile.getName();
      //
      if (coreValidity) {
        System.out.printf("Firma XML contenida en documento %s: válida\n", signatureFileName);
      } else {
        System.err.printf("Firma XML contenida en documento %s: inválida\n", signatureFileName);
      }
    } catch (final XMLSignatureException ex) {
      System.out.println("Problema al realizar la validación de la firma");
    }   

  }

}