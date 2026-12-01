package base;
/**
 * @author MAZ
 * 
 * Esta clase no requiere modificaciones.
 * 
 */
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestOutputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.util.Base64;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.zip.DeflaterInputStream;
//
final class DocumentDigester {
  
  static private final String CLASSNAME = DocumentDigester.class.getName();
  static private final Logger LOGGER = Logger.getLogger(CLASSNAME);  
  
  static private final String DIGEST_ALGORITHM = "SHA3-512"; 
  
  private final MessageDigest md;
  
  DocumentDigester (final PublicKey key)
          throws NoSuchAlgorithmException, GeneralSecurityException {
    try {
      md = MessageDigest.getInstance(DIGEST_ALGORITHM);
    } catch (final NoSuchAlgorithmException ex) {
      LOGGER.log(Level.WARNING, "algoritmo de resumen digital no disponible", ex);
      throw ex;
    }
  }
  
  @SuppressWarnings("empty-statement")
  void digest (final File file,
               final String alias,
               final String uri) throws FileNotFoundException, IOException {
    
    // Se obtiene el resumen digital SHA3-512 del fichero.
    final String resume;
    try (final FileInputStream fis = new FileInputStream(file);
         final DeflaterInputStream dis = new DeflaterInputStream(fis);
         final DigestOutputStream dos =
                 new DigestOutputStream(OutputStream.nullOutputStream(), md)) {
      
      // Se recorre el stream de entrada para generar el resumen digital.
      // Dado que no se requiere procesar la información del fichero de entrada,
      // resulta más eficiente y seguro transferir el contenido del stream
      // de entrada a un stream inoperativo (clase NullOutputStream; todos
      // los métodos de escritura sobre el stream inoperativo son métodos
      // vacíos; no hacen nada).
      dis.transferTo(dos);
    
      resume = Base64.getEncoder().encodeToString(md.digest());
      
    } catch (final FileNotFoundException ex) {
      LOGGER.log(Level.WARNING, "fichero no encontrado", ex);
      throw ex;
    } catch (final IOException ex) {
      LOGGER.log(Level.WARNING, "problema de I/O al leer fichero", ex);
      throw ex;
    }
    
    // Se genera el documento XML con el resumen digital encriptado del fichero.
    // Posteriormente, a este documento se le añade una firma que asegura
    // su integridad (cualquier cambio invalidará la firma).
    // Cualquier cambio posterior en el contenido del fichero del que se
    // ha obtenido el resumen digital se podrá detectar al no coincidir
    // el resumen digital del documento manipulado con el resumen guardado
    // en el fichero de firma.

    // Proporciona la ubicación del sistema de ficheros desde la que se ejecuta
    // la aplicación; evita tener que especificar System.getProperty("user.dir").
    final FileSystem fileSystem = FileSystems.getDefault();  

    // Ruta al documento a firmar: ${user.dir}/data/signed.documents/filename.xsig
    final Path pathToXsigFile = fileSystem.getPath("data", "signed.documents", file.getName() + ".xsig");
    
    // Estructura de documento XML totalmente inoficial.
    try (final BufferedWriter writer = Files.newBufferedWriter(pathToXsigFile)) {
      writer.write("<XSIGNATURE>\n");
      writer.write("<URI>");
      writer.write(uri);
      writer.write("</URI>\n");      
      writer.write("<NID>");
      writer.write(alias);
      writer.write("</NID>\n"); 
      writer.write("<DIGEST-ALGORITHM>");
      writer.write(DIGEST_ALGORITHM);
      writer.write("</DIGEST-ALGORITHM>\n");       
      writer.write("<DIGEST-VALUE>");
      writer.write(resume);
      writer.write("</DIGEST-VALUE>\n");      
      writer.write("</XSIGNATURE>");
    } catch (final IOException ex) {
      LOGGER.log(Level.WARNING, "problema de I/O al escribir fichero", ex);
      throw ex;
    }
    
  }
  
}
