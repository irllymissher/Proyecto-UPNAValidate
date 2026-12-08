package client;
//

import static java.net.HttpURLConnection.HTTP_OK;
import java.io.DataInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Path;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.zip.DeflaterInputStream;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.xml.sax.SAXException;
import org.xml.sax.helpers.DefaultHandler;
import xsigparser.XsignatureParser;
import java.security.KeyManagementException;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
//

final class UPNAValideClientTask {

    static private final String CLASS_NAME = UPNAValideClientTask.class.getName();
    static private final Logger LOGGER = Logger.getLogger(CLASS_NAME);

    static final DocumentBuilderFactory PARSER_FACTORY;

    static {
        // Se instancia la factoría de parsers.
        PARSER_FACTORY = DocumentBuilderFactory.newInstance();
        try {

            // Se configura la factoría de parsers.
            PARSER_FACTORY.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            PARSER_FACTORY.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            // Es fundamental que el parser del documento
            // de firma XML pueda tratar espacios de nombres.
            PARSER_FACTORY.setNamespaceAware(true);
            PARSER_FACTORY.setExpandEntityReferences(false);

            LOGGER.config("factoría configurada");

        } catch (final ParserConfigurationException ex) {
            System.err.printf("Problema de configuración del parser XML");
            System.exit(0);
        }
    }

    // Ficheros que participan en la validación
    private final File signatureFile;
    private final File documentFile;
    // Nodo raíz <XSIGNATURE> del documento de firma
    private final Element xsignature;

    public UPNAValideClientTask(final String filename)
            throws FileNotFoundException, ParserConfigurationException {

        final FileSystem fileSystem = FileSystems.getDefault();

        // Documento académico
        final Path pathToDocument = fileSystem.getPath("data", "client", filename);
        this.documentFile = pathToDocument.toFile();
        if (!documentFile.exists()) {
            throw new FileNotFoundException(documentFile.getName());
        }

        //Documento de firma XML
        final Path pathToSignatureFile = fileSystem.getPath("data", "client", filename + ".xsig");
        this.signatureFile = pathToSignatureFile.toFile();
        if (!signatureFile.exists()) {
            throw new FileNotFoundException(signatureFile.getName());
        }

        // Representación en memoria del documento de firma XML
        final Document document = getDOM(signatureFile);
        if (document == null) {
            throw new IllegalArgumentException("Problema al procesar fichero con firma XML");
        }
        this.xsignature = document.getDocumentElement();

    }

    public boolean verify() throws IOException, URISyntaxException {
        return verifyDigest() ? verifySignature() : false;
    }

    private Document getDOM(final File signatureFile) {

        // Construir el objeto Document a partir del contenido del fichero de firma
        // En su caso, hay que atrapar, registrar excepciones y devolver null.
        /**
         * Fuentes: - XMLDocumentVerifier de base - Comentario del esqueleto:
         * registrar y devolver null
         */
        try {
            final DocumentBuilder db = PARSER_FACTORY.newDocumentBuilder();
            db.setErrorHandler(new DefaultHandler());
            return db.parse(signatureFile);
        } catch (final ParserConfigurationException ex) {
            LOGGER.log(Level.WARNING, "hay un problema en la configuracion del parser", ex);
            return null;
        } catch (final SAXException ex) {
            LOGGER.log(Level.WARNING, "error en la interpretacion del fichero de la firma", ex);
            return null;
        } catch (final FileNotFoundException ex) {
            LOGGER.log(Level.WARNING, "no se ha encontrado el fichero de firma", ex);
            return null;
        } catch (final IOException ex) {
            LOGGER.log(Level.WARNING, "problema de I/O en el fichero de firma", ex);
            return null;
        }

    }

    private boolean verifyDigest() throws FileNotFoundException {
        final String digest;
        final String resume;
        final XsignatureParser xsigParser = new XsignatureParser();
        final MessageDigest md;
        // 1: extraer nombre de algoritmo de resumen digital e instanciar objeto
        // 2: extraer resumen digital contenido en el documento de firma
        // 3: obtener resumen digital del contenido del documento
        // 4: comparar ambos resúmenes

        // 1: se extrae el nombre de algoritmo de resumen digital
        //    y se instancia un objeto de clase MessageDigest.
        /**
         * Fuentes: - XsignatureParser.getDigestAlgorithm() de xsigparser -
         * Constructor de DocumentDigester de base (MessageDigest.getInstance) -
         * Teoria: Tema 3a (MessageDigest)
         */
        try {
            final String digestAlgorithm = xsigParser.getDigestAlgorithm(xsignature);
            md = MessageDigest.getInstance(digestAlgorithm);
        } catch (final IllegalArgumentException ex) {
            LOGGER.log(Level.WARNING, "documento de firma sin elemento", ex);
            return false;
        } catch (final NoSuchAlgorithmException ex) {
            LOGGER.log(Level.WARNING, "algoritmo no disponible", ex);
            return false;
        }
        // 2: se extrae el resumen contenido en el documento de firma
        // Fuente: XsignatureParser.getDigestValue() 
        // de xsigparser (trim por si el XML trae espacios)s
        try {
            digest = xsigParser.getDigestValue(xsignature).trim();
        } catch (final IllegalArgumentException ex) {
            LOGGER.log(Level.WARNING, "documento de firma sin elemento digest", ex);
            return false;
        }
        // 3: se obtiene resumen digital del contenido del documento.
        /**
         * Fuentes:
         *      - DocumentDigester.digest() con DeflaterInputStream
         *      - Teoria: Tema 3a (streams con filtro, DigestOutputStream)
         */
        try (final FileInputStream fis = new FileInputStream(documentFile);
             final DeflaterInputStream dis = new DeflaterInputStream(fis);
             final DigestOutputStream dos =
                     new DigestOutputStream(OutputStream.nullOutputStream(), md)) {

            dis.transferTo(dos);

            resume = Base64.getEncoder().encodeToString(md.digest());

        } catch (final FileNotFoundException ex) {
            LOGGER.log(Level.WARNING, "error, fichero no encontrado", ex);
            throw ex;
        } catch (final IOException ex) {
            LOGGER.log(Level.WARNING, "error de I/O al leer fichero", ex);
            return false;
        }
        // 4: comparación de ambos resúmenes
        return (digest.compareTo(resume) == 0);

    }

    private boolean verifySignature() throws IOException, URISyntaxException {
        // 1: extraer URI del documento de firma e instanciar objeto de clase URI
        /**
         * Fuentes:
         *      - XsignatureParser.getServerURI() de xsigparser
         *      - ClientSortingRequest.request() de HttpsSortingService (catch de URISyntaxException)
         */
        final XsignatureParser xsigParser = new XsignatureParser();
        final URI uri;
        try {
            uri = new URI(xsigParser.getServerURI(xsignature));
        } catch (final IllegalArgumentException ex) {
            LOGGER.log(Level.WARNING, "el documento de firma sin elemento URI", ex);
            return false;
        } catch (final URISyntaxException ex) {
            LOGGER.log(Level.WARNING, "URI mal creada", ex);
            throw ex;
        }
        LOGGER.log(Level.INFO, "URI de servicio: {0}", uri);
        
        //2: instanciar un cliente HTTP, realizar la petición y procesar la respuesta
        /**
         * Fuentes:
         *      - Constructor de ClientSortingRequest de HttpsSortingService (SSLContext)
         */
        final SSLContext sslContext;
        try {
            sslContext = SSLContext.getInstance("TLSv1.3");
            sslContext.init(null, null, null);
        } catch (final KeyManagementException ex) {
            LOGGER.log(Level.WARNING, "la contraseña de acceso a truststore incorrecta", ex);
            return false;
        } catch (final NoSuchAlgorithmException ex) {
            LOGGER.log(Level.WARNING, "error en la configuración del contexto SSL/TLS", ex);
            return false;
        }
        /**
         * Fuentes:
         *      - ClientSortingRequest.request() de HttpsSortingService
         *      - Teoria: Anexo 1 (BodyPublishers.ofFile, BodyHandlers.ofInputStream)
         *      - Enunciado 8: respuesta booleana con DataInputStream
         */
        try {

            final var client = HttpClient.newBuilder().
                    version(HttpClient.Version.HTTP_2).
                    sslContext(sslContext).
                    build();

            final var request = HttpRequest.newBuilder()
                    .PUT(HttpRequest.BodyPublishers.ofFile(signatureFile.toPath()))
                    .uri(uri)
                    .build();

            final HttpResponse<InputStream> response =
                    client.send(request, HttpResponse.BodyHandlers.ofInputStream());

            if (response.statusCode() == HTTP_OK) {
                try (InputStream is = response.body();
                     DataInputStream dis = new DataInputStream(is)) {
                    return dis.readBoolean();
                }
            } else {
                LOGGER.log(Level.INFO, "codigo de respuesta {0}", response.statusCode());
                return false;
            }

        } catch (final SSLHandshakeException ex) {
            LOGGER.log(Level.WARNING, "error en negociacion TLS/SSL", ex);
            throw ex;
        } catch (final IOException ex) {
            LOGGER.log(Level.WARNING, "error de I/O en conexion con servicio HTTPS", ex);
            throw ex;
        } catch (final InterruptedException ex) {
            LOGGER.log(Level.WARNING, "la operacion fue interrumpida", ex);
            return false;
        }
    }

}
