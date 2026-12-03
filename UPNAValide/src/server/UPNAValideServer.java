package server;

/**
 *
 * @author MAZ
 */
import static java.util.concurrent.TimeUnit.MILLISECONDS;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import java.net.BindException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.KeyStore;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.validation.Schema;
//

public final class UPNAValideServer {

    static private final String CLASS_NAME = UPNAValideServer.class.getName();
    static private final Logger LOGGER = Logger.getLogger(CLASS_NAME);

    static private final String ENDPOINT = "/valide";

    // Singleton: solo se va a instanciar un objeto de clase UPNAValideServer
    static private UPNAValideServer SERVER = null;

    // Servidor HTTPS: una vez arrancado, queda a la escucha hasta su detención.
    private final HttpsServer httpsServer;

    ////////////////////////////////////
    // Método que arranca el servicio //
    ////////////////////////////////////
    static public void start(final int port,
            final int nthreads,
            final Schema schema,
            final KeyStore keystore) throws Exception {

        if (SERVER != null) {
            return;
        }

        // Instanciación de singleton
        synchronized (UPNAValideServer.class) {
            if (SERVER == null) {
                SERVER = new UPNAValideServer(port, nthreads, schema, keystore);
            }
        }

    }

    // Constructor privado
    private UPNAValideServer(final int port,
            final int nthreads,
            final Schema schema,
            final KeyStore keystore) throws Exception {

        // 1: obtención de la factoría de parsers de ficheros de firma XML; hay
        //    que usar el método privado getParserFactory() definido más abajo.
        // 2: instanciación del manejador de peticiones:
        // - Factoría para instanciar un parser con el que procesar el fichero de firma
        // - Esquema para validar la estructura del documento de firma recibido
        // - Keystore donde buscar la clave pública del autor/a del documento
        // 3: configuración del servidor HTTPS
        final HttpsServer __PROVISIONAL_httpsServer = null;
        this.httpsServer = __PROVISIONAL_httpsServer;

    }

    ////////////////////////////////////
    // Método que detiene el servicio //
    ////////////////////////////////////
    static public void stop() {
        if (SERVER == null) {
            return;
        }
        SERVER.httpsServer.stop(0);
        final ExecutorService executor = (ExecutorService) SERVER.httpsServer.getExecutor();
        executor.shutdown();
        // Bucle que espera hasta terminar todas las tareas en curso y encoladas.
        // Evita que el proceso del lanzador del servicio finalice antes de que
        // se hayan atendido todas las tareas aceptadas.
        boolean isTerminated;
        do {
            try {
                // Consulta cada segundo si todavía quedan tareas activas.
                isTerminated = executor.awaitTermination(1000, MILLISECONDS);
            } catch (final InterruptedException ex) {
                LOGGER.log(Level.SEVERE, "{0}", ex);
                return;
            }
        } while (!isTerminated);
        SERVER = null;
        LOGGER.info("tareas pendientes completadas");
        LOGGER.info("servicio detenido");
    }

    private DocumentBuilderFactory getParserFactory()
            throws ParserConfigurationException {
        // Se instancia la factoría de parsers.
        final DocumentBuilderFactory parserFactory = DocumentBuilderFactory.newInstance();
        // Se configura la factoría de parsers.
        parserFactory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        parserFactory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        // Es fundamental que el parser del documento
        // de firma XML pueda tratar espacios de nombres.
        parserFactory.setNamespaceAware(true);
        parserFactory.setIgnoringElementContentWhitespace(true);
        parserFactory.setExpandEntityReferences(false);
        return parserFactory;
    }

}
