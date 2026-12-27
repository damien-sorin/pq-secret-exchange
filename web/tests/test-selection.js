function createTestSelection(categories) {
  const params = new URLSearchParams(location.search);
  const requested = params.getAll('category').flatMap((value) => value.split(','));
  const unknown = requested.filter((name) => !Object.hasOwn(categories, name));
  if (unknown.length) throw new Error(`Unknown test category: ${unknown.join(', ')}`);
  const selected = new Set(requested.length ? requested : Object.keys(categories));
  const navigation = document.getElementById('testCategories');
  const addLink = (name, label) => {
    const url = new URL(location.href);
    url.searchParams.delete('category');
    if (name) url.searchParams.set('category', name);
    const link = document.createElement('a');
    link.href = url.href;
    link.textContent = label;
    const item = document.createElement('li');
    item.append(link);
    navigation.append(item);
  };
  navigation.replaceChildren();
  addLink(null, 'All categories');
  for (const [name, description] of Object.entries(categories)) {
    addLink(name, `${name}: ${description}`);
  }
  return {
    has: (name) => selected.has(name),
    description: [...selected].join(', '),
  };
}
