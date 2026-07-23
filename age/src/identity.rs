use std::{
    fs::File,
    io::{self, BufRead},
};

use zeroize::Zeroize;

use crate::{
    Callbacks, DecryptError, EncryptError, IdentityFileConvertError, NoCallbacks,
    util::LimitedReader, x25519,
};

#[cfg(feature = "cli-common")]
use crate::cli_common::file_io::InputReader;

#[cfg(feature = "plugin")]
use crate::plugin;

const IDENTITY_SIZE_LIMIT: usize = 1 << 24; // 16 MiB

/// A native (non-plugin) age identity.
///
/// This is the union of the identity types that age can serialize to a
/// Bech32 secret-key string in an identity file. It exists so that
/// [`IdentityFileEntry`] can carry any of them without becoming plugin-only.
///
/// The `TagPq` variant is boxed because `tagpq::Identity` carries the ML-KEM
/// decapsulation key (~3.3 KB); boxing keeps `IdentityFileEntry` small for the
/// common X25519 case.
#[derive(Clone)]
enum NativeIdentity {
    /// The standard X25519 age identity type.
    X25519(x25519::Identity),
    /// The rage-proposed tagged post-quantum identity type
    /// (see [`crate::tagpq::Identity`]).
    TagPq(Box<crate::tagpq::Identity>),
    /// The rage-proposed anonymous post-quantum identity type (X-Wing)
    /// (see [`crate::pq::Identity`]).
    Pq(Box<crate::pq::Identity>),
    /// The rage-proposed tagged X-Wing identity type
    /// (see [`crate::tagxwing::Identity`]).
    TagXWing(Box<crate::tagxwing::Identity>),
}

/// The supported kinds of identities within an [`IdentityFile`].
#[derive(Clone)]
enum IdentityFileEntry {
    /// A native (non-plugin) age identity.
    Native(NativeIdentity),
    /// A plugin-compatible identity.
    #[cfg(feature = "plugin")]
    #[cfg_attr(docsrs, doc(cfg(feature = "plugin")))]
    Plugin(plugin::Identity),
}

impl IdentityFileEntry {
    #[allow(unused_variables)]
    pub(crate) fn into_identity(
        self,
        callbacks: impl Callbacks,
    ) -> Result<Box<dyn crate::Identity + Send + Sync>, DecryptError> {
        match self {
            IdentityFileEntry::Native(NativeIdentity::X25519(i)) => Ok(Box::new(i)),
            IdentityFileEntry::Native(NativeIdentity::TagPq(i)) => Ok(i),
            IdentityFileEntry::Native(NativeIdentity::Pq(i)) => Ok(i),
            IdentityFileEntry::Native(NativeIdentity::TagXWing(i)) => Ok(i),
            #[cfg(feature = "plugin")]
            IdentityFileEntry::Plugin(i) => Ok(Box::new(
                crate::plugin::Plugin::new(i.plugin())
                    .map_err(DecryptError::PluginResolve)
                    .map(|plugin| {
                        crate::plugin::IdentityPluginV1::from_parts(plugin, vec![i], callbacks)
                    })?,
            )),
        }
    }
}

/// A list of identities that has been parsed from some input file.
///
/// The maximum supported file size is 16 MiB.
pub struct IdentityFile<C: Callbacks> {
    filename: Option<String>,
    identities: Vec<IdentityFileEntry>,
    pub(crate) callbacks: C,
}

impl IdentityFile<NoCallbacks> {
    /// Parses one or more identities from a file containing valid UTF-8.
    pub fn from_file(filename: String) -> io::Result<Self> {
        File::open(&filename)
            .map(io::BufReader::new)
            .and_then(|data| IdentityFile::parse_identities(Some(filename), data))
    }

    /// Parses one or more identities from a buffered input containing valid UTF-8.
    pub fn from_buffer<R: io::BufRead>(data: R) -> io::Result<Self> {
        Self::parse_identities(None, data)
    }

    /// Parses one or more identities from an [`InputReader`];
    #[cfg(feature = "cli-common")]
    pub fn from_input_reader(reader: InputReader) -> io::Result<Self> {
        let filename = reader.filename().map(String::from);
        Self::parse_identities(filename, io::BufReader::new(reader))
    }

    fn parse_identities<R: io::BufRead>(filename: Option<String>, data: R) -> io::Result<Self> {
        let mut identities = vec![];

        let data = LimitedReader::new(data, IDENTITY_SIZE_LIMIT);

        for (line_number, line) in data.lines().enumerate() {
            let mut line = line?;
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            match line.parse::<x25519::Identity>() {
                Ok(identity) => {
                    identities.push(IdentityFileEntry::Native(NativeIdentity::X25519(
                        identity,
                    )));
                }
                _ => match line.parse::<crate::tagpq::Identity>() {
                    Ok(identity) => {
                        identities.push(IdentityFileEntry::Native(NativeIdentity::TagPq(
                            Box::new(identity),
                        )));
                    }
                    _ => match line.parse::<crate::pq::Identity>() {
                        Ok(identity) => {
                            identities.push(IdentityFileEntry::Native(NativeIdentity::Pq(
                                Box::new(identity),
                            )));
                        }
                        _ => match line.parse::<crate::tagxwing::Identity>() {
                            Ok(identity) => {
                                identities.push(IdentityFileEntry::Native(
                                    NativeIdentity::TagXWing(Box::new(identity)),
                                ));
                            }
                            _ => {
                        if let Some(identity) = {
                            #[cfg(feature = "plugin")]
                            {
                                line.parse::<plugin::Identity>().ok()
                            }

                            #[cfg(not(feature = "plugin"))]
                            None
                        } {
                            #[cfg(feature = "plugin")]
                            {
                                identities.push(IdentityFileEntry::Plugin(identity));
                            }

                            // Add a binding to provide a type when plugins are disabled.
                            #[cfg(not(feature = "plugin"))]
                            let _: () = identity;
                    } else {
                        line.zeroize();

                        // Return a line number in place of the line, so we don't leak the file
                        // contents in error messages.
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            if let Some(filename) = filename {
                                format!(
                                    "identity file {} contains non-identity data on line {}",
                                    filename,
                                    line_number + 1
                                )
                            } else {
                                format!(
                                    "identity file contains non-identity data on line {}",
                                    line_number + 1
                                )
                            },
                        ));
                    }
                    }
                    }
                }
            }
            }

            line.zeroize();
        }

        Ok(IdentityFile {
            filename,
            identities,
            callbacks: NoCallbacks,
        })
    }
}

impl<C: Callbacks> IdentityFile<C> {
    /// Sets the provided callbacks on this identity file, so that if this is an encrypted
    /// identity, it can potentially be decrypted.
    pub fn with_callbacks<D: Callbacks>(self, callbacks: D) -> IdentityFile<D> {
        IdentityFile {
            filename: self.filename,
            identities: self.identities,
            callbacks,
        }
    }

    /// Writes a recipients file containing the recipients corresponding to the identities
    /// in this file.
    ///
    /// Returns an error if this file is empty, or if it contains plugin identities (which
    /// can only be converted by the plugin binary itself).
    pub fn write_recipients_file<W: io::Write>(
        &self,
        mut output: W,
    ) -> Result<(), IdentityFileConvertError> {
        if self.identities.is_empty() {
            return Err(IdentityFileConvertError::NoIdentities {
                filename: self.filename.clone(),
            });
        }

        for identity in &self.identities {
            match identity {
                IdentityFileEntry::Native(NativeIdentity::X25519(sk)) => {
                    writeln!(output, "{}", sk.to_public())
                        .map_err(IdentityFileConvertError::FailedToWriteOutput)?
                }
                IdentityFileEntry::Native(NativeIdentity::TagPq(sk)) => {
                    writeln!(output, "{}", sk.to_public())
                        .map_err(IdentityFileConvertError::FailedToWriteOutput)?
                }
                IdentityFileEntry::Native(NativeIdentity::Pq(sk)) => {
                    writeln!(output, "{}", sk.to_public())
                        .map_err(IdentityFileConvertError::FailedToWriteOutput)?
                }
                IdentityFileEntry::Native(NativeIdentity::TagXWing(sk)) => {
                    writeln!(output, "{}", sk.to_public())
                        .map_err(IdentityFileConvertError::FailedToWriteOutput)?
                }
                #[cfg(feature = "plugin")]
                IdentityFileEntry::Plugin(id) => {
                    return Err(IdentityFileConvertError::IdentityFileContainsPlugin {
                        filename: self.filename.clone(),
                        plugin_name: id.plugin().to_string(),
                    });
                }
            }
        }

        Ok(())
    }

    /// Returns recipients for the identities in this file.
    ///
    /// Plugin identities will be merged into one [`Recipient`] per unique plugin.
    ///
    /// [`Recipient`]: crate::Recipient
    pub fn to_recipients(&self) -> Result<Vec<Box<dyn crate::Recipient + Send>>, EncryptError> {
        let mut recipients = RecipientsAccumulator::new();
        recipients.with_identities_ref(self);
        recipients.build(
            #[cfg(feature = "plugin")]
            self.callbacks.clone(),
        )
    }

    /// Returns the identities in this file.
    pub(crate) fn to_identities(
        &self,
    ) -> impl Iterator<Item = Result<Box<dyn crate::Identity + Send + Sync>, DecryptError>> + '_
    {
        self.identities
            .iter()
            .map(|entry| entry.clone().into_identity(self.callbacks.clone()))
    }

    /// Returns the identities in this file.
    pub fn into_identities(
        self,
    ) -> Result<Vec<Box<dyn crate::Identity + Send + Sync>>, DecryptError> {
        self.identities
            .into_iter()
            .map(|entry| entry.into_identity(self.callbacks.clone()))
            .collect()
    }
}

pub(crate) struct RecipientsAccumulator {
    recipients: Vec<Box<dyn crate::Recipient + Send>>,
    #[cfg(feature = "plugin")]
    plugin_recipients: Vec<plugin::Recipient>,
    #[cfg(feature = "plugin")]
    plugin_identities: Vec<plugin::Identity>,
}

impl RecipientsAccumulator {
    pub(crate) fn new() -> Self {
        Self {
            recipients: vec![],
            #[cfg(feature = "plugin")]
            plugin_recipients: vec![],
            #[cfg(feature = "plugin")]
            plugin_identities: vec![],
        }
    }

    #[cfg(feature = "cli-common")]
    pub(crate) fn push(&mut self, recipient: Box<dyn crate::Recipient + Send>) {
        self.recipients.push(recipient);
    }

    #[cfg(feature = "plugin")]
    pub(crate) fn push_plugin(&mut self, recipient: plugin::Recipient) {
        self.plugin_recipients.push(recipient);
    }

    #[cfg(feature = "armor")]
    pub(crate) fn extend(
        &mut self,
        iter: impl IntoIterator<Item = Box<dyn crate::Recipient + Send>>,
    ) {
        self.recipients.extend(iter);
    }

    #[cfg(feature = "cli-common")]
    pub(crate) fn with_identities<C: Callbacks>(&mut self, identity_file: IdentityFile<C>) {
        for entry in identity_file.identities {
            match entry {
                IdentityFileEntry::Native(NativeIdentity::X25519(i)) => {
                    self.recipients.push(Box::new(i.to_public()))
                }
                IdentityFileEntry::Native(NativeIdentity::TagPq(i)) => {
                    self.recipients.push(Box::new(i.to_public()))
                }
                IdentityFileEntry::Native(NativeIdentity::Pq(i)) => {
                    self.recipients.push(Box::new(i.to_public()))
                }
                IdentityFileEntry::Native(NativeIdentity::TagXWing(i)) => {
                    self.recipients.push(Box::new(i.to_public()))
                }
                #[cfg(feature = "plugin")]
                IdentityFileEntry::Plugin(i) => self.plugin_identities.push(i),
            }
        }
    }

    pub(crate) fn with_identities_ref<C: Callbacks>(&mut self, identity_file: &IdentityFile<C>) {
        for entry in &identity_file.identities {
            match entry {
                IdentityFileEntry::Native(NativeIdentity::X25519(i)) => {
                    self.recipients.push(Box::new(i.to_public()))
                }
                IdentityFileEntry::Native(NativeIdentity::TagPq(i)) => {
                    self.recipients.push(Box::new(i.to_public()))
                }
                IdentityFileEntry::Native(NativeIdentity::Pq(i)) => {
                    self.recipients.push(Box::new(i.to_public()))
                }
                IdentityFileEntry::Native(NativeIdentity::TagXWing(i)) => {
                    self.recipients.push(Box::new(i.to_public()))
                }
                #[cfg(feature = "plugin")]
                IdentityFileEntry::Plugin(i) => self.plugin_identities.push(i.clone()),
            }
        }
    }

    #[cfg_attr(not(feature = "plugin"), allow(unused_mut))]
    pub(crate) fn build(
        mut self,
        #[cfg(feature = "plugin")] callbacks: impl Callbacks,
    ) -> Result<Vec<Box<dyn crate::Recipient + Send>>, EncryptError> {
        #[cfg(feature = "plugin")]
        {
            // Collect the names of the required plugins.
            let mut plugin_names = self
                .plugin_recipients
                .iter()
                .map(|r| r.plugin())
                .chain(self.plugin_identities.iter().map(|i| i.plugin()))
                .collect::<Vec<_>>();
            plugin_names.sort_unstable();
            plugin_names.dedup();

            // Find the required plugins.
            for plugin_name in plugin_names {
                self.recipients.push(Box::new(
                    plugin::RecipientPluginV1::new(
                        plugin_name,
                        &self.plugin_recipients,
                        &self.plugin_identities,
                        callbacks.clone(),
                    )
                    .map_err(EncryptError::PluginResolve)?,
                ))
            }
        }

        Ok(self.recipients)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use age_core::secrecy::ExposeSecret;
    use std::io::BufReader;

    use super::{IdentityFile, IdentityFileEntry, NativeIdentity};

    pub(crate) const TEST_SK: &str =
        "AGE-SECRET-KEY-1GQ9778VQXMMJVE8SK7J6VT8UJ4HDQAJUVSFCWCM02D8GEWQ72PVQ2Y5J33";

    fn valid_secret_key_encoding(keydata: &str, num_keys: usize) {
        let buf = BufReader::new(keydata.as_bytes());
        let f = IdentityFile::from_buffer(buf).unwrap();
        assert_eq!(f.identities.len(), num_keys);
        match &f.identities[0] {
            IdentityFileEntry::Native(NativeIdentity::X25519(identity)) => {
                assert_eq!(identity.to_string().expose_secret(), TEST_SK)
            }
            IdentityFileEntry::Native(NativeIdentity::TagPq(_)) => panic!(),
            IdentityFileEntry::Native(NativeIdentity::Pq(_)) => panic!(),
            IdentityFileEntry::Native(NativeIdentity::TagXWing(_)) => panic!(),
            #[cfg(feature = "plugin")]
            IdentityFileEntry::Plugin(_) => panic!(),
        }
    }

    #[test]
    fn secret_key_encoding() {
        valid_secret_key_encoding(TEST_SK, 1);
    }

    #[test]
    fn secret_key_lf() {
        valid_secret_key_encoding(&format!("{TEST_SK}\n"), 1);
    }

    #[test]
    fn two_secret_keys_lf() {
        valid_secret_key_encoding(&format!("{TEST_SK}\n{TEST_SK}"), 2);
    }

    #[test]
    fn secret_key_with_comment_lf() {
        valid_secret_key_encoding(&format!("# Foo bar baz\n{TEST_SK}"), 1);
        valid_secret_key_encoding(&format!("{TEST_SK}\n# Foo bar baz"), 1);
    }

    #[test]
    fn secret_key_with_empty_line_lf() {
        valid_secret_key_encoding(&format!("\n\n{TEST_SK}"), 1);
    }

    #[test]
    fn secret_key_crlf() {
        valid_secret_key_encoding(&format!("{TEST_SK}\r\n"), 1);
    }

    #[test]
    fn two_secret_keys_crlf() {
        valid_secret_key_encoding(&format!("{TEST_SK}\r\n{TEST_SK}"), 2);
    }

    #[test]
    fn secret_key_with_comment_crlf() {
        valid_secret_key_encoding(&format!("# Foo bar baz\r\n{TEST_SK}"), 1);
        valid_secret_key_encoding(&format!("{TEST_SK}\r\n# Foo bar baz"), 1);
    }

    #[test]
    fn secret_key_with_empty_line_crlf() {
        valid_secret_key_encoding(&format!("\r\n\r\n{TEST_SK}"), 1);
    }

    #[test]
    fn incomplete_secret_key_encoding() {
        let buf = BufReader::new(&TEST_SK.as_bytes()[..4]);
        assert!(IdentityFile::from_buffer(buf).is_err());
    }

    /// Generates a tagpq identity, returns its secret-key line and the
    /// matching recipient.
    fn fresh_tagpq_identity_line() -> (String, crate::tagpq::Recipient) {
        let identity = crate::tagpq::Identity::generate();
        let recipient = identity.to_public();
        let line = identity.to_string().expose_secret().to_owned();
        (line, recipient)
    }

    #[test]
    fn identity_file_loads_tagpq() {
        let (line, recipient) = fresh_tagpq_identity_line();
        let buf = BufReader::new(line.as_bytes());
        let f = IdentityFile::from_buffer(buf).unwrap();
        assert_eq!(f.identities.len(), 1);
        // The parsed identity round-trips back to the same recipient.
        let parsed_recipient = match &f.identities[0] {
            IdentityFileEntry::Native(NativeIdentity::TagPq(i)) => i.to_public(),
            _ => panic!("expected a TagPq native identity"),
        };
        assert_eq!(parsed_recipient, recipient);
    }

    #[test]
    fn identity_file_mixed() {
        let (tagpq_line, _) = fresh_tagpq_identity_line();
        let mixed = format!("{}\n{}", TEST_SK, tagpq_line);
        let buf = BufReader::new(mixed.as_bytes());
        let f = IdentityFile::from_buffer(buf).unwrap();
        assert_eq!(f.identities.len(), 2);
        // Both variants are present.
        let mut saw_x25519 = false;
        let mut saw_tagpq = false;
        for entry in &f.identities {
            match entry {
                IdentityFileEntry::Native(NativeIdentity::X25519(_)) => saw_x25519 = true,
                IdentityFileEntry::Native(NativeIdentity::TagPq(_)) => saw_tagpq = true,
                IdentityFileEntry::Native(NativeIdentity::Pq(_)) => panic!("unexpected pq identity"),
                IdentityFileEntry::Native(NativeIdentity::TagXWing(_)) => panic!("unexpected tagxwing identity"),
                #[cfg(feature = "plugin")]
                IdentityFileEntry::Plugin(_) => panic!("unexpected plugin identity"),
            }
        }
        assert!(saw_x25519, "x25519 identity missing from mixed file");
        assert!(saw_tagpq, "tagpq identity missing from mixed file");
    }

    #[test]
    fn tagpq_decrypt_end_to_end() {
        use age_core::format::FileKey;
        use rand::{rand_core::UnwrapErr, rngs::SysRng, Rng};
        use crate::Recipient as _;

        // Generate an identity; serialize + reparse it through IdentityFile to
        // exercise Component 2 the same way `rage -d -i` would.
        let identity = crate::tagpq::Identity::generate();
        let recipient = identity.to_public();
        let line = identity.to_string().expose_secret().to_owned();

        let mut file_key_bytes = [0u8; 16];
        UnwrapErr(SysRng).fill_bytes(&mut file_key_bytes);
        let file_key = FileKey::new(Box::new(file_key_bytes));

        // Wrap with the recipient.
        let (stanzas, _) = recipient.wrap_file_key(&file_key).unwrap();

        // Load the identity file via the standard parser path, then convert
        // to a `Box<dyn Identity>` exactly as the decrypt CLI does.
        let buf = BufReader::new(line.as_bytes());
        let identity_file = IdentityFile::from_buffer(buf).unwrap();
        let identities: Vec<Box<dyn crate::Identity + Send + Sync>> =
            identity_file.into_identities().unwrap();
        assert_eq!(identities.len(), 1);

        let recovered = identities[0]
            .unwrap_stanza(&stanzas[0])
            .expect("stanza was wrapped to this recipient")
            .expect("decryption should succeed");
        assert_eq!(recovered.expose_secret(), file_key.expose_secret());
    }
}
