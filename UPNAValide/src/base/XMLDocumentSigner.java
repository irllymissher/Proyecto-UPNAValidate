package base;
/**
 * @author MAZ
 * 
 * Esta clase sirve para generar un documento XML con la firma digital
 * del fichero especificado como tercer argumento.
 * La firma se genera con la clave privada asociada al alias especificado
 * como segundo argumento.
 * Como primer argumento hay que proporcionar el nombre del keystore que
 * contiene la clave privada.
 * Con vistas a simplificar el código y el empleo de la clase, la contraseña
 * de acceso al keystore se proporciona como cuarto argumento.
 * 
 */
import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.UnrecoverableEntryException;
import java.security.cert.CertificateException;
import java.util.List;
import javax.security.auth.DestroyFailedException;
import javax.xml.crypto.MarshalException;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.transform.*;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import javax.xml.crypto.dsig.*;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.keyinfo.*;
import javax.xml.crypto.dsig.spec.*;
import org.w3c.dom.Document;
import org.xml.sax.SAXException;
//
public final class XMLDocumentSigner {

  static private final String VALIDE_ALIAS = "valide";

  public static void main (final String[] args) throws KeyStoreException {
    
    if (args.length != 6) {
      System.err.println("Usage: file-to-sign alias keystore-filename truststore-filename password URI-verification-server");
      return;
    }
    
    //
    final String alias = args[1]; 
    final String filename = args[0];
    final String keystoreName = args[2];    
    final String truststoreName = args[3];
    // Como se ha explicado, habría que pedir la constraseña mediante  
    // un mecanismo que la devolviera sobre un array de caracteres.
    // En Java, una contraseña NUNCA se puede guardar en un string.
    final char[] password = args[4].toCharArray();
    //
    final URI uri;
    try {
      uri = new URI(args[5]);
    } catch (final URISyntaxException ex) {
      System.err.println("URI problemática");
      return;
    }
    
    // Proporciona la ubicación del sistema de ficheros desde la que se ejecuta
    // la aplicación; evita tener que especificar System.getProperty("user.dir").
    final FileSystem fileSystem = FileSystems.getDefault();    


    // Load keystore in RAM
    final KeyStore ks;
    try {
      
      // Ruta al keystore: ${user.dir}/keystores/keystoreName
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
    
    // Get service public key from truststore
    final PublicKey servicePublicKey;
    try {
      
      // Ruta al keystore: ${user.dir}/keystores/keystoreName
      final Path pathToKeystore = fileSystem.getPath("keystores", "base", truststoreName);
      final File keystoreFile = pathToKeystore.toFile();     
      
      // Get user password and load keystore
      final KeyStore _ks = KeyStore.getInstance(keystoreFile, password);
      servicePublicKey = _ks.getCertificate(VALIDE_ALIAS).getPublicKey();
      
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

    /* Get private and public keys from keystore */
    final PrivateKey privateKey;
    final PublicKey publicKey;   
    try {
      // Para acceder a una entrada protegida del keystore cargado en memoria RAM
      // hay proporcionar la contraseña del mismo.
      // El contexto de protección sirve para mantener esa contraseña protegida
      // (encriptada) en memoria RAM durante la operación con el keystore.
      final KeyStore.PasswordProtection passwdProt =
              new KeyStore.PasswordProtection(password);
      final KeyStore.PrivateKeyEntry pkEntry =
              (KeyStore.PrivateKeyEntry) ks.getEntry(alias, passwdProt);
      try {
        // Dado que esta clase accede a una única entrada del keystore,
        // la protección de la contraseña se destruye una vez se ha
        // recuperado esa entrada.        
        passwdProt.destroy();
      } catch (final DestroyFailedException ex) {
        System.err.println("No se ha podido destruir el contexto de protección");
        System.err.println("Informe al personal técnico");
      }
      privateKey = pkEntry.getPrivateKey();
      publicKey  = pkEntry.getCertificate().getPublicKey();

    } catch (final NoSuchAlgorithmException ex) {
      System.err.println("No se dispone del algoritmo para generar el contexto de protección");
      System.out.println(ex.getCause());
      return;
    } catch (final UnrecoverableEntryException ex) {
      System.err.println("No es posible acceder a entrada asociada al alias " + alias + " (contraseña posiblemente incorrecta)");
      System.out.println(ex.getCause());      
      return;
    } catch (final KeyStoreException ex) {
      System.err.println("Problema en keystore (keystore no cargado en memoria)");
      System.out.println(ex.getCause());      
      return;
    }
    
    // Ruta al documento a firmar: ${user.dir}/data/filename
    final Path pathToFile = fileSystem.getPath("data", filename);
    final File file = pathToFile.toFile();
    // Ruta al keystore: ${user.dir}/keystores/keystoreName
    final Path pathToKeystore = fileSystem.getPath("keystores", "base", keystoreName);
    final File keystoreFile = pathToKeystore.toFile();  
    try {
      
      // Se obtiene el documento XSIGNATURE con el resumen digital SHA3-512 del fichero a firmar.      
      final DocumentDigester reducer = new DocumentDigester(servicePublicKey);
      reducer.digest(file, alias, uri.toString());      
      
    } catch (final NoSuchAlgorithmException ex) {
      System.err.println("No se dispone del algoritmo de resumen digital especificado");
      return;
    } catch (final GeneralSecurityException ex) {
      System.err.println("Problema en encriptado RSA de resumen digital");
      return;
    } catch (final FileNotFoundException ex) {
      System.err.println("Fichero " + file.getName() + " no encontrado");
      return;
    } catch (final IOException ex) {
      System.err.println("Problema de I/O con fichero " + file.getName());
      return;
    }

    // Se instancia el objeto de estructura (clase Document)
    // para acceder a los elementos del documento XML a firmar.
    final Document doc;    
    try {
      
      final String xsigFilename = file.getName() + ".xsig";
      final Path pathToSignedDocument = fileSystem.getPath("data", "signed.documents", xsigFilename);
      final File xsigFile = pathToSignedDocument.toFile();

      final DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();       
      dbf.setNamespaceAware(true);
      doc = dbf.newDocumentBuilder().parse(xsigFile);

    } catch (final FileNotFoundException ex) {
      System.err.println("Fichero a firmar no encontrado");
      return;
    } catch (final IOException ex) {
      System.err.println("Problema de I/O con el fichero");
      return;
    } catch (final ParserConfigurationException ex) {
      System.err.println("Problema de configuración del parser XML");  
      System.out.println(ex.getCause());  
      return;
    } catch (final SAXException ex) {
      System.err.println("Formato de fichero de resumen incorrecto");
      System.out.println(ex.getCause());        
      return;
    }

    // Create a DOM XMLSignatureFactory that will
    // be used to generate the enveloped signature.
    final XMLSignatureFactory xmlSignatureFactory = XMLSignatureFactory.getInstance("DOM");

    // Create a Reference to the enveloped document (in this case we are
    // signing the whole document, so a URI of "" signifies that) and
    // also specify the SHA3-512 digest algorithm and the ENVELOPED Transform. 
    final Reference ref;
    try {

      final DigestMethod digestMethod =
              xmlSignatureFactory.newDigestMethod(DigestMethod.SHA3_512, null);
      final Transform transform =
              xmlSignatureFactory.newTransform(Transform.ENVELOPED, (TransformParameterSpec) null);
      ref = xmlSignatureFactory.newReference("", digestMethod, List.of(transform), null, null);
      
    } catch (final NoSuchAlgorithmException ex) {
      System.err.println("No se dispone del algoritmo de resumen digital especificado");
      System.out.println(ex.getCause());        
      return;
    } catch (final InvalidAlgorithmParameterException ex) {
      System.err.println("Parámetros de configuración no válidos");
      System.out.println(ex.getCause());        
      return;
    }

    // Create the SignedInfo
    final SignedInfo si;
    try {
      // A representation of the XML CanonicalizationMethod element as defined
      // in the W3C Recommendation for XML-Signature Syntax and Processing.
      final String canonicalizationAlgorithm = CanonicalizationMethod.INCLUSIVE_WITH_COMMENTS;
      final CanonicalizationMethod cm =
              xmlSignatureFactory.newCanonicalizationMethod(canonicalizationAlgorithm, (C14NMethodParameterSpec) null);
      final String signatureMethod = SignatureMethod.RSA_SHA512;
      final SignatureMethod sm =
              xmlSignatureFactory.newSignatureMethod(signatureMethod, null);
      si = xmlSignatureFactory.newSignedInfo(cm, sm, List.of(ref));
    } catch (final NoSuchAlgorithmException ex) {
      System.err.println("No se dispone del algoritmo de firma digital especificado");
      System.out.println(ex.getCause());        
      return;
    } catch (final InvalidAlgorithmParameterException ex) {
      System.err.println("Parámetros de configuración no válidos");
      System.out.println(ex.getCause());        
      return;
    }

    // Genera la signatura firmada
    final XMLSignature signature;
    try {
      
      // Create a KeyValue containing the public key
      final KeyInfoFactory kif = xmlSignatureFactory.getKeyInfoFactory();
      final KeyValue kv = kif.newKeyValue(publicKey);
      
      // Create a KeyInfo and add the KeyValue to it
      final KeyInfo ki = kif.newKeyInfo(List.of(kv));
      
      // Create the XMLSignature (but don't sign it yet)
      signature = xmlSignatureFactory.newXMLSignature(si, ki);
      
      // Create a DOMSignContext and specify the DSA PrivateKey and
      // location of the resulting XMLSignature's parent element
      final DOMSignContext dsc = new DOMSignContext(privateKey, doc.getDocumentElement());
      // Namespace for <Signature> element
      dsc.setBaseURI(XMLSignature.XMLNS);
      
      // Marshal, generate and sign the enveloped signature
      signature.sign(dsc);

    } catch (final KeyException ex) {
      System.err.println("Problema al manipular la clave pública a incluir en documento de firma");
      System.out.println(ex.getCause());  
      return;
    } catch (final XMLSignatureException ex) {
      System.err.println("Problema al generar la firma digital");
      System.out.println(ex.getCause());        
      return;
    } catch (final MarshalException ex) {
      System.err.println("Problema al incrustar firma en objeto remoto");
      System.out.println(ex.getCause());        
      return;
    }
 
    // Fichero en el que depositar la signatura firmada
    final String xsigFilename = file.getName() + ".xsig";
    final Path pathToSignedFile = fileSystem.getPath("data", "signed.documents", xsigFilename);
    final File xsigFile = pathToSignedFile.toFile(); 

    // Depósito de la signatura firmada en un fichero
    try (final OutputStream fos = new FileOutputStream(xsigFile)) {
      
      final TransformerFactory tf = TransformerFactory.newInstance();
      final Transformer transformer = tf.newTransformer();
      transformer.transform(new DOMSource(doc), new StreamResult(fos));
      
      System.out.printf("Firma depositada en fichero %s\n", xsigFile.getName());
      
    } catch (final FileNotFoundException ex) {
      System.err.println("Ubicación desconocida para nuevo fichero");
    } catch (final IOException ex) {
      System.err.println("Problema de I/O al escribir en fichero");
    } catch (final TransformerConfigurationException ex) {
      System.err.println("Problema en configuración del transformador del árbol DOM");
      System.out.println(ex.getCause());  
    } catch (final TransformerException ex) {
      System.err.println("Problema en transformación del árbol DOM");
      System.out.println(ex.getCause());        
    }

  }

}

