import { site, page } from './build.mjs';

const FR = 'Bienvenue dans notre boutique. Nous livrons les meilleurs produits pour vous et votre famille. Les prix sont avec les taxes et la livraison est offerte sur une commande de 50 $. Découvrez nos collections dans la boutique et profitez des offres pour les membres. Nous sommes à votre écoute du lundi au vendredi.';
const PT = 'Bem-vindo à nossa loja. Você encontra os melhores produtos para sua casa, com frete grátis para compras acima de R$ 199,90. Nossa equipe está pronta para ajudar você pelo chat, e também pelo telefone. Os pedidos são enviados pelo correio com mais rapidez. Adicionar ao carrinho. Não perca as ofertas da semana, são para todos os nossos clientes.';
const EN_POLICY = 'Privacy policy. This policy explains how we collect, use and share your personal information when you use our shop and our services, and the choices you have about that. We keep this policy up to date and review it every year so that it stays accurate for our visitors and our customers, and we will tell you when it changes.';
const policy = (text) => ({ url: 'https://shop.example/privacy', offsite: false, status: 200, title: 'Privacy', text });
const br = (over = {}) => site({ siteHost: 'loja.com.br', html: '<html lang="pt-BR"><body></body></html>', pageText: PT, ...over });

export const cases = [
  // intl-qc-privacy-officer
  { id: 'intl-qc-privacy-officer', name: 'policy names the privacy officer with an email', evidence: site({ privacyPolicy: policy(`${EN_POLICY} Privacy officer: our Chief Operating Officer, privacy@shop.example.`) }), want: 'pass' },
  { id: 'intl-qc-privacy-officer', name: 'French policy names the responsable with an email', evidence: site({ privacyPolicy: policy('Politique de confidentialité. Responsable de la protection des renseignements personnels : la directrice générale, vieprivee@boutique.ca.') }), want: 'pass' },
  { id: 'intl-qc-privacy-officer', name: 'policy with no officer', evidence: site({ privacyPolicy: policy(EN_POLICY) }), want: 'warn' },
  { id: 'intl-qc-privacy-officer', name: 'officer named with no contact', evidence: site({ privacyPolicy: policy(`${EN_POLICY} We have appointed a privacy officer who oversees this policy and our staff training.`) }), want: 'warn' },
  { id: 'intl-qc-privacy-officer', name: 'no privacy policy link at all', evidence: site({ privacyPolicy: null }), want: 'warn' },
  { id: 'intl-qc-privacy-officer', name: 'policy link but no text read', evidence: site({ privacyPolicy: policy('') }), want: 'manual' },

  // intl-br-encarregado
  { id: 'intl-br-encarregado', name: 'policy names the encarregado with an email', evidence: br({ privacyPolicy: policy('Política de Privacidade. Encarregado pelo tratamento de dados pessoais: Maria Silva, dpo@loja.com.br.') }), want: 'pass' },
  { id: 'intl-br-encarregado', name: 'policy with no encarregado', evidence: br({ privacyPolicy: policy('Política de Privacidade. Explicamos como usamos os seus dados pessoais quando você compra na loja.') }), want: 'warn' },
  { id: 'intl-br-encarregado', name: 'no privacy policy link at all', evidence: br({ privacyPolicy: null }), want: 'warn' },

  // intl-policy-language
  { id: 'intl-policy-language', name: 'English site, English policy', evidence: site({ privacyPolicy: policy(EN_POLICY) }), want: 'pass' },
  { id: 'intl-policy-language', name: 'French Quebec site, English-only policy', evidence: site({ siteHost: 'boutique.ca', pageText: FR, privacyPolicy: policy(EN_POLICY) }), want: 'warn' },
  { id: 'intl-policy-language', name: 'French site, English policy, Quebec not chosen (false alarm)', evidence: site({ siteHost: 'boutique.ca', pageText: FR, privacyPolicy: policy(EN_POLICY) }), regions: ['US', 'EU'], want: 'pass' },
  { id: 'intl-policy-language', name: 'Brazilian site, English-only policy', evidence: br({ privacyPolicy: policy(EN_POLICY) }), want: 'warn' },
  { id: 'intl-policy-language', name: 'Brazilian site, Portuguese policy', evidence: br({ privacyPolicy: policy(`Política de Privacidade. ${PT}`) }), want: 'pass' },
  { id: 'intl-policy-language', name: 'Spanish site is not read as Portuguese (false alarm)', evidence: site({ siteHost: 'tienda.mx', pageText: 'Bienvenido a nuestra tienda. Los mejores productos para usted y su familia, con envío gratis por compras de más de $50. Las ofertas del mes están disponibles para todos los clientes que se registren. Nuestro equipo está aquí para ayudarle como siempre, con una atención que nos distingue.', privacyPolicy: policy(EN_POLICY) }), want: 'pass' },

  // intl-br-withdrawal
  { id: 'intl-br-withdrawal', name: 'US shop with no Brazil signs (false alarm)', evidence: site({ pageText: 'Shop mugs. Add to cart. $12.00.' }), want: 'pass' },
  { id: 'intl-br-withdrawal', name: 'Brazilian shop with no mention of the right', evidence: br(), want: 'warn' },
  { id: 'intl-br-withdrawal', name: 'Brazilian shop with returns page stating arrependimento', evidence: br({ pages: [page('refund', 'Trocas e devoluções. Você pode exercer o direito de arrependimento em até 7 dias do recebimento.')] }), want: 'pass' },
  { id: 'intl-br-withdrawal', name: '"entrega em 7 dias" alone is not the right (false alarm)', evidence: br({ pageText: `${PT} Entrega em 7 dias úteis para todo o Brasil.` }), want: 'warn' },

  // intl-br-seller-id
  { id: 'intl-br-seller-id', name: 'Brazilian shop with CNPJ and address', evidence: br({ pageText: `${PT} Loja Exemplo Ltda. CNPJ 12.345.678/0001-90. Rua Augusta, 1500, São Paulo, CEP 01304-001.` }), want: 'pass' },
  { id: 'intl-br-seller-id', name: 'Brazilian shop without CNPJ', evidence: br(), want: 'warn' },
  { id: 'intl-br-seller-id', name: 'Portuguese blog that sells nothing (false alarm)', evidence: site({ siteHost: 'blog.com.br', pageText: 'Bem-vindo ao nosso blog. Você encontra dicas para sua casa e para o seu jardim, com fotos e ideias que são fáceis de seguir. Nossa equipe escreve também sobre viagens, e os textos são para todos os nossos leitores. Não perca as novidades da semana com mais ideias.' }), want: 'pass' },

  // intl-au-privacy-policy-topics
  { id: 'intl-au-privacy-policy-topics', name: 'policy covers APP 1.4 topics', evidence: site({ privacyPolicy: policy('Privacy policy. The kinds of personal information we collect include your name and email. We use it for the purpose of fulfilling orders. You can ask to access or correct your personal information. To complain, email privacy@shop.example; we respond within 30 days, and you can then contact the OAIC. We may disclose information to providers overseas, in the United States and Ireland.') }), want: 'pass' },
  { id: 'intl-au-privacy-policy-topics', name: 'policy missing complaints and overseas', evidence: site({ privacyPolicy: policy('Privacy policy. Information we collect includes your name. We use it for the purpose of fulfilling orders. You can request access to your personal information.') }), want: 'warn' },
  { id: 'intl-au-privacy-policy-topics', name: 'no policy text', evidence: site({ privacyPolicy: null }), want: 'manual' },
];
