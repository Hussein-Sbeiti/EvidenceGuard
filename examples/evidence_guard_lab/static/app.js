const output = document.querySelector('#output');
for (const form of document.querySelectorAll('form')) {
  form.addEventListener('submit', async event => {
    event.preventDefault();
    const query = new URLSearchParams(new FormData(form));
    try {
      const response = await fetch(form.dataset.endpoint + '?' + query);
      const data = await response.json();
      // Intentionally vulnerable DOM sink for scanner testing.
      output.innerHTML = JSON.stringify(data, null, 2);
    } catch (error) {
      output.textContent = String(error);
    }
  });
}
