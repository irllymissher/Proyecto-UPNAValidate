package client;
//
import java.io.FileNotFoundException;
import java.io.IOException;
import java.net.URISyntaxException;
import javax.xml.parsers.ParserConfigurationException;
//
public final class UPNAValideClientMain {

  public static void main (final String[] args) {

    if (args.length < 1) {
      System.err.println("Uso: <nombre documento>");
      System.err.println("Es necesario indicar el nombre del documento académico a verificar.");      
      System.err.println("Se espera que en el directorio data/client exista otro " +
                         "fichero con el mismo nombre y extensión .xsig añadida.");
      return;
    }

    try {
      final String filename = args[0];
      final UPNAValideClientTask clientTask = new UPNAValideClientTask(filename);
      if (clientTask.verify()) {
        System.out.printf("Se ha verificado la autenticidad e integridad del documento %s\n", filename);
      } else {
        System.err.printf("El documento no es auténtico o ha sido modificado\n");
      }
    } catch (final ParserConfigurationException ex) {
      System.err.printf("Problema de configuración del parser XML\n");
    } catch (final FileNotFoundException ex) {
      System.err.printf("Fichero %s no encontrado.\n", ex.getMessage());
    } catch (final IOException ex) {
      System.err.printf("Problema de conexión con servidor\n");
    } catch (final IllegalArgumentException ex) {
      System.err.printf("Documento de firma XML inválido\n");
    } catch (URISyntaxException ex) {
      System.err.printf("Problema con URI\n");
    }

  }
  
}
