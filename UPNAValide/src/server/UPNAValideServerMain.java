package server;
/**
 *
 * @author MAZ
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
import java.security.cert.CertificateException;
import java.util.InputMismatchException;
import java.util.Scanner;
import javax.xml.XMLConstants;
import javax.xml.validation.Schema;
import javax.xml.validation.SchemaFactory;
import org.xml.sax.SAXException;
//
public final class UPNAValideServerMain {

  static public void main (final String[] args) {

    if (args.length < 5) {
      System.err.println("Uso: "
              + "<port: int> "
              + "<número de hebras: int> "
              + "<lecturers: truststore> "
              + "<lecturers: password> "
              + "<schema: xsigschema>");
      return;
    }

    // Puerto de operación
    final int port = Integer.parseInt(args[0]);
    
    // Número de hebras obreras
    final int nworkers = Integer.parseInt(args[1]);
    if (nworkers < 1) {
      System.err.printf("Número de hebras incorrecto: %d\n", nworkers);
      return;
    }
    // Carga del keystore con claves públicas del claustro
      final String lecturersKeystoreName = args[2];
    final char[] password = args[3].toCharArray();
    final KeyStore trustStore = loadLecturerKeystore(lecturersKeystoreName, password);
    if (trustStore == null) {
      System.out.println("Problema al cargar el keystore con certificados");
      return;
    }
      
    // Carga del esquema de validación de documentos de firma
    final String schemaName = args[4];
    final Schema schema = loadSchema(schemaName);
    if (schema == null) {
      System.out.println("Problema al cargar el esquema de validación");
      return;
    }

    // Se arranca el servidor
    try {
      UPNAValideServer.start(port, nworkers, schema, trustStore);
    } catch (final Exception ex) {
      System.err.println("Problema en arranque de servidor");
      System.err.println(ex);
      return;
    }
    
    // Se espera hasta parada
    menu();
    
    // Se detine el servidor.
    UPNAValideServer.stop();
    
  }

  static private void menu () {

    final Scanner scanner = new Scanner(System.in);

    int opcion;
    do {

      System.out.println("Opciones:");
      System.out.println("  0 - Salir");
      System.out.print("Introduce opción: ");

      try {
        opcion = scanner.nextInt();
        scanner.nextLine();

      } catch (final InputMismatchException ex) {
        scanner.nextLine();
        opcion = Integer.MAX_VALUE;
      }

    } while (opcion != 0);

  }

  static private KeyStore loadLecturerKeystore (final String keystoreName,
                                                final char[] password) {

    // Carga en memoria RAM del keystore con claves públicas del claustro docente
    final FileSystem fileSystem = FileSystems.getDefault();
    final Path pathToKeystore = fileSystem.getPath("keystores", "server", keystoreName);
    final File keystoreFile = pathToKeystore.toFile();
    try {
      return KeyStore.getInstance(keystoreFile, password);
    } catch (final FileNotFoundException ex) {
      System.err.println("Truststore no encontrado");
    }  catch (final KeyStoreException ex) {
      System.err.println("Error al cargar el truststore");
    } catch (final NoSuchAlgorithmException ex) {
      System.err.println("No se ha encontrado el algoritmo requerido");
    } catch (final IOException ex) {
      System.err.println("Error de I/O al leer el almacen de claves");
    } catch (final CertificateException ex) {
      System.err.println("Problema con el certificado");
    } catch (final Exception ex) {
      System.err.println("Error desconocido");
      System.out.println(ex);
    }

    return null;

  }

  static private Schema loadSchema (final String schemaName) {

    try {
    // Prepara el esquema que servirá para validar la estructura
    // de los documentos XML que incluyen la firma separada.
    //
    // La especificación del esquema a emplear en la validación de firmas
    // de documentos debe encontrarse en el archivo etc/xsig.upna.xsd
    final FileSystem fileSystem = FileSystems.getDefault();
    final Path pathToXsigSchema = fileSystem.getPath("etc", schemaName);
    // Create a SchemaFactory capable of understanding WXS schemas.
    final String w3c_xml_schema = XMLConstants.W3C_XML_SCHEMA_NS_URI;
    final SchemaFactory factory = SchemaFactory.newInstance(w3c_xml_schema);
    // Build a WXS schema, represented by a Schema instance.
    return factory.newSchema(pathToXsigSchema.toFile());
    
    } catch (final SAXException ex) {
      System.err.println("Problema en carga de esquema");
    }
    
    return null;
    
  } 

}
