import './style.css';
import {
  renderMarquee,
  renderWhyPillars,
  renderServices,
  renderFullDirectory,
  renderCaseStudies,
  renderProcessSteps,
  renderClientele,
  renderTestimonials,
  renderBlogPosts,
  populateContactServices,
} from './js/renderers.js';
import { initNavigation } from './js/navigation.js';
import { initAnimations } from './js/animations.js';
import { initInteractions } from './js/interactions.js';

document.addEventListener('DOMContentLoaded', () => {
  // 1. Render structured verified Scalar content
  renderMarquee();
  renderWhyPillars();
  renderServices('all');
  renderFullDirectory();
  renderCaseStudies();
  renderProcessSteps();
  renderClientele();
  renderTestimonials();
  renderBlogPosts();
  populateContactServices();

  // 2. Initialize navigation, motion, and interactive UI
  initNavigation();
  initInteractions();
  initAnimations();
});
